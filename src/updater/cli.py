import argparse
import base64
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import rfc8785
import yaml

from .build import apply_delta, bundle_bytes, delta_bytes, merge, sha256
from .sources import (expand_index, fetch_raw, load_exclusions, load_indexes,
                      load_sources, resolve_sha)

SCHEMA = 1
DELTA_WINDOW = 5
SOURCE_REPO = "https://github.com/osservatorionessuno/bugbane-updater"


def _full(version: int) -> str:
    return f"indicators-{version}.json"


def _index_html(meta: dict, full: str, deltas: list[str]) -> str:
    rows = "\n".join(f'<li><a href="deltas/{d}">{d}</a></li>' for d in deltas) or "<li>none</li>"
    return f"""<!doctype html>
<meta charset="utf-8">
<title>Bugbane indicators v{meta['version']}</title>
<h1>Bugbane indicators</h1>
<p>schema {meta['schema']}, version {meta['version']}, built {meta['build_date']}</p>
<ul>
<li><a href="update.json">update.json</a> — signed metadata</li>
<li><a href="{full}">{full}</a> — full STIX bundle (sha256 {meta['sha256']})</li>
</ul>
<h2>deltas</h2>
<ul>
{rows}
</ul>
<p><a href="{SOURCE_REPO}">source repository</a> · <a href="{SOURCE_REPO}/releases">release history</a></p>
"""


def cmd_build(args):
    config, archive = Path(args.config), Path(args.archive)
    dist = Path(args.dist) / f"v{SCHEMA}"
    archive.mkdir(parents=True, exist_ok=True)
    (dist / "deltas").mkdir(parents=True, exist_ok=True)

    exclusions = load_exclusions(config / "exclusions.yaml")

    cache: dict = {}
    def sha_of(repo, branch):
        if (repo, branch) not in cache:
            cache[(repo, branch)] = resolve_sha(repo, branch)
        return cache[(repo, branch)]

    # Targets = upstream index entries (auto-discovered) + your own sources.
    targets, provenance = [], []
    for idx in load_indexes(config / "sources.yaml"):
        isha = sha_of(idx.repo, idx.branch)
        idata = fetch_raw(idx.repo, isha, idx.path)
        provenance.append({"repo": idx.repo, "branch": idx.branch, "sha": isha,
                           "path": idx.path, "sha256": sha256(idata), "index": True})
        refs, skipped = expand_index(idata)
        for name in skipped:
            print(f"skip non-github index entry: {name}")
        targets += refs
    for s in load_sources(config / "sources.yaml"):
        targets += [(s.repo, s.branch, p) for p in s.paths]

    raw = []
    for repo, branch, path in dict.fromkeys(targets):   # dedup, preserve order
        rsha = sha_of(repo, branch)
        data = fetch_raw(repo, rsha, path)
        raw.append((path, data))
        provenance.append({"repo": repo, "branch": branch, "sha": rsha,
                           "path": path, "sha256": sha256(data)})

    objects = merge(raw, exclusions)
    full_bytes = bundle_bytes(objects)
    full_hash = sha256(full_bytes)

    prev_file = archive / "update.json"
    prev = None
    if prev_file.exists():
        doc = json.loads(prev_file.read_bytes())
        prev = doc.get("signed", doc)
    static_file = config / "signed.yaml"
    static = (yaml.safe_load(static_file.read_text()) or {}) if static_file.exists() else {}
    if reserved := {"schema", "sha256", "version", "build_date"} & static.keys():
        sys.exit(f"signed.yaml may not set {sorted(reserved)}")
    signed = {**static, "schema": SCHEMA, "sha256": full_hash}
    # any change to the signed body besides version/build_date forces a version
    if prev and signed == {k: v for k, v in prev.items() if k not in ("version", "build_date")}:
        print(f"no change (version {prev['version']})")
        return
    version = prev["version"] + 1 if prev else 1

    (archive / _full(version)).write_bytes(full_bytes)
    (archive / f"manifest-{version}.json").write_text(json.dumps({
        "version": version, "build_date": args.build_date, "full_sha256": full_hash,
        "sources": provenance,
        "exclusions": {"ids": sorted(exclusions.ids), "values": sorted(exclusions.values)},
    }, indent=2, sort_keys=True))

    deltas = []
    for v in range(max(1, version - DELTA_WINDOW), version):
        old_file = archive / _full(v)
        if not old_file.exists():
            continue
        name = f"delta-{v}-{version}.diff"
        (dist / "deltas" / name).write_bytes(delta_bytes(old_file.read_bytes(), full_bytes))
        deltas.append(name)

    (dist / f"{full_hash}.json").write_bytes(full_bytes)
    signed |= {"version": version, "build_date": args.build_date}
    (dist / "update.json").write_bytes(rfc8785.dumps(signed))
    prev_file.write_bytes(rfc8785.dumps(signed))
    (dist / "index.html").write_text(_index_html(signed, f"{full_hash}.json", deltas))
    print(f"version {version}: {len(objects)} objects, {len(deltas)} deltas")


def _keyid(pubkey: Path) -> str:
    # sigsum key hash: sha256 of the raw ed25519 key from an ssh-ed25519 pubkey line
    blob = base64.b64decode(pubkey.read_text().split()[1])
    return hashlib.sha256(blob[-32:]).hexdigest()


def cmd_seal(args):
    path = Path(args.dist) / f"v{SCHEMA}" / "update.json"
    doc = json.loads(path.read_bytes())
    proofs = doc.get("proofs", {})
    proofs[_keyid(Path(args.key))] = Path(args.proof).read_text()
    path.write_bytes(rfc8785.dumps({"proofs": proofs, "signed": doc.get("signed", doc)}))


def cmd_verify(args):
    dist, archive = Path(args.dist) / f"v{SCHEMA}", Path(args.archive)
    doc = json.loads((dist / "update.json").read_bytes())
    meta = doc.get("signed", doc)
    if meta.get("schema") != SCHEMA:
        sys.exit(f"schema {meta.get('schema')} under v{SCHEMA}/ path")
    full = (dist / f"{meta['sha256']}.json").read_bytes()
    if sha256(full) != meta["sha256"]:
        sys.exit("full hash mismatch")
    for f in sorted((dist / "deltas").glob(f"delta-*-{meta['version']}.diff")):
        old = archive / _full(int(f.stem.split("-")[1]))
        if old.exists() and sha256(apply_delta(old.read_bytes(), f.read_bytes())) != meta["sha256"]:
            sys.exit(f"{f.name}: does not reproduce full")
    print(f"version {meta['version']} ok")

    if args.policy and args.key and shutil.which("sigsum-verify"):
        text = doc.get("proofs", {}).get(_keyid(Path(args.key)))
        if not text:
            sys.exit("no proof for the given key")
        proof = dist / "update.json.proof.tmp"
        proof.write_text(text)
        subprocess.run(["sigsum-verify", "-k", args.key, "-p", args.policy, str(proof)],
                       input=rfc8785.dumps(meta), check=True)
        proof.unlink()
        print("sigsum proof ok")


def main(argv=None):
    p = argparse.ArgumentParser(prog="bugbane-updater")
    sub = p.add_subparsers(required=True)

    b = sub.add_parser("build", help="fetch sources, emit full + deltas + update.json")
    b.add_argument("--build-date", required=True, help="ISO 8601 UTC, passed in for determinism")
    b.add_argument("--config", default="config")
    b.add_argument("--archive", default="archive")
    b.add_argument("--dist", default="dist")
    b.set_defaults(func=cmd_build)

    s = sub.add_parser("seal", help="embed a sigsum proof into update.json (repeat per key)")
    s.add_argument("--proof", required=True)
    s.add_argument("--key", required=True, help="submitter public key (ssh-ed25519)")
    s.add_argument("--dist", default="dist")
    s.set_defaults(func=cmd_seal)

    v = sub.add_parser("verify", help="check hashes and delta-reproduces-full")
    v.add_argument("--dist", default="dist")
    v.add_argument("--archive", default="archive")
    v.add_argument("--policy")
    v.add_argument("--key")
    v.set_defaults(func=cmd_verify)

    args = p.parse_args(argv)
    args.func(args)
