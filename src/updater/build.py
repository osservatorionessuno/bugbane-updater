# Deterministic bundle and delta construction.
# The full bundle is a valid STIX bundle with one object per line.

import difflib
import hashlib
import json
import re
import uuid

import rfc8785

_HEAD = b'{"id":"bundle--8f1d6c3e-2a4b-5c6d-8e9f-0a1b2c3d4e5f","objects":['
_TAIL = b'],"type":"bundle"}'
_NS = uuid.UUID("8f1d6c3e-2a4b-5c6d-8e9f-0a1b2c3d4e5f")
_EPOCH = "2000-01-01T00:00:00.000Z"
_VOLATILE = ("created", "modified", "valid_from")


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def obj_bytes(obj: dict) -> bytes:
    return rfc8785.dumps(obj)


def parse_objects(data: bytes) -> list[dict]:
    doc = json.loads(data)
    if isinstance(doc, dict):
        return list(doc.get("objects", [doc]))
    if isinstance(doc, list):
        return doc
    raise ValueError("unrecognized STIX document")


def canonicalize(objects: list[dict]) -> list[dict]:
    # volatile timestamps -> constant, id -> uuid5(body), refs remapped
    def stable_id(obj):
        body = {k: v for k, v in obj.items() if k != "id"}
        return f"{obj['type']}--{uuid.uuid5(_NS, obj_bytes(body).decode())}"

    idmap, out, with_refs = {}, [], []
    for o in objects:
        o = dict(o)
        for k in _VOLATILE:
            if k in o:
                o[k] = _EPOCH
        if any(k.endswith(("_ref", "_refs")) for k in o):
            with_refs.append(o)
        else:
            idmap[o["id"]] = o["id"] = stable_id(o)
            out.append(o)
    for o in with_refs:
        for k, v in o.items():
            if k.endswith("_ref") and isinstance(v, str):
                o[k] = idmap.get(v, v)
            elif k.endswith("_refs") and isinstance(v, list):
                o[k] = [idmap.get(x, x) for x in v]
        o["id"] = stable_id(o)
        out.append(o)
    return out


def merge(raw_files: list[tuple[str, bytes]], exclusions) -> list[dict]:
    objects = [o for _path, data in raw_files for o in parse_objects(data) if o.get("id")]
    by_id: dict[str, dict] = {}
    for obj in canonicalize(objects):
        if obj["id"] not in by_id and not exclusions.excludes(obj):
            by_id[obj["id"]] = obj
    return list(by_id.values())


def _lines(objects: list[dict]) -> list[bytes]:
    if not objects:
        raise ValueError("empty object set")
    return [obj_bytes(o) for o in sorted(objects, key=lambda o: o["id"])]


def bundle_bytes(objects: list[dict]) -> bytes:
    return _HEAD + b"\n" + b",\n".join(_lines(objects)) + b"\n" + _TAIL + b"\n"


def delta_bytes(old: bytes, new: bytes) -> bytes:
    diff = difflib.unified_diff(old.decode().splitlines(keepends=True),
                                new.decode().splitlines(keepends=True), "old", "new", n=0)
    return "".join(diff).encode()


def apply_delta(full: bytes, delta: bytes) -> bytes:
    # Reference for the client-side apply: strict zero-context unified diff.
    src = full.split(b"\n")
    out, pos = [], 0
    for line in delta.split(b"\n"):
        if line.startswith(b"@@"):
            m = re.match(rb"@@ -(\d+)(?:,(\d+))?", line)
            start, count = int(m[1]), int(m[2]) if m[2] is not None else 1
            cut = start - 1 if count else start  # count 0 = insert after line `start`
            out += src[pos:cut]
            pos = cut + count
        elif line.startswith(b"+") and not line.startswith(b"+++"):
            out.append(line[1:])
    out += src[pos:]
    return b"\n".join(out)
