import base64
import hashlib
import json

import rfc8785

from updater import cli
from updater.build import (apply_delta, bundle_bytes, canonicalize, delta_bytes,
                           merge, parse_objects)
from updater.cli import cmd_seal
from updater.sources import Exclusions, expand_index

NONE = Exclusions(set(), set())


def obj(i, value="evil.com"):
    return {"id": f"indicator--{i:08}", "type": "indicator",
            "pattern": f"[domain-name:value = '{value}']"}


def test_bundle_deterministic_and_valid():
    objs = [obj(2), obj(1)]
    data = bundle_bytes(objs)
    assert data == bundle_bytes(list(reversed(objs)))
    doc = json.loads(data)
    assert doc["type"] == "bundle"
    assert parse_objects(data) == sorted(objs, key=lambda o: o["id"])


def test_delta_reproduces_full():
    old = bundle_bytes([obj(1), obj(2), obj(3)])
    new = bundle_bytes([obj(2, "changed.com"), obj(3), obj(4)])
    assert apply_delta(old, delta_bytes(old, new)) == new


def test_exclusions_exact_not_substring():
    ex = Exclusions(ids=set(), values={"evil.com"})
    assert ex.excludes(obj(1))
    assert not ex.excludes(obj(2, "notevil.com"))


def _pubkey(path, raw):
    blob = b"\x00\x00\x00\x0bssh-ed25519\x00\x00\x00\x20" + raw
    path.write_text("ssh-ed25519 " + base64.b64encode(blob).decode() + " test\n")


def test_seal_multi_key(tmp_path):
    meta = {"schema": 1, "version": 3, "sha256": "ab" * 32}
    (tmp_path / "v1").mkdir()
    (tmp_path / "v1" / "update.json").write_bytes(rfc8785.dumps(meta))
    for i, proof in enumerate(["proof a\n", "proof b\n"]):
        raw = bytes([i]) * 32
        _pubkey(tmp_path / f"k{i}.pub", raw)
        (tmp_path / f"p{i}").write_text(proof)
        cmd_seal(type("A", (), {"dist": str(tmp_path), "proof": str(tmp_path / f"p{i}"),
                                "key": str(tmp_path / f"k{i}.pub")}))
    doc = json.loads((tmp_path / "v1" / "update.json").read_bytes())
    assert doc["proofs"][hashlib.sha256(bytes(32)).hexdigest()] == "proof a\n"
    assert doc["proofs"][hashlib.sha256(b"\x01" * 32).hexdigest()] == "proof b\n"
    assert rfc8785.dumps(doc["signed"]) == rfc8785.dumps(meta)


def test_merge_dedup_and_exclude():
    files = [("a", bundle_bytes([obj(1), obj(2, "keep.me")])),
             ("b", bundle_bytes([obj(7, "keep.me")]))]  # same content, regenerated id
    merged = merge(files, Exclusions(set(), {"evil.com"}))
    assert len(merged) == 1 and "keep.me" in merged[0]["pattern"]


def test_canonicalize_stable_across_regeneration():
    a = dict(obj(1, "x.com"), created="2026-01-01T00:00:00Z", modified="2026-01-01T00:00:00Z")
    b = dict(a, id="indicator--99999999", created="2026-05-01T09:30:00Z",
             modified="2026-05-01T09:30:00Z")
    assert bundle_bytes(canonicalize([a])) == bundle_bytes(canonicalize([b]))


def test_canonicalize_remaps_refs():
    ind = obj(1)
    mal = {"id": "malware--00000002", "type": "malware", "name": "m"}
    rel = {"id": "relationship--00000003", "type": "relationship",
           "source_ref": ind["id"], "target_ref": mal["id"]}
    out = {o["type"]: o for o in canonicalize([ind, mal, rel])}
    assert out["relationship"]["source_ref"] == out["indicator"]["id"]
    assert out["relationship"]["target_ref"] == out["malware"]["id"]


def test_expand_index():
    idx = b"""indicators:
  - type: github
    name: A
    github: {owner: o1, repo: r1, branch: main, path: a.stix2}
  - type: github
    name: B
    github: {owner: o2, repo: r2, path: b.stix2}
  - type: other
    name: C
"""
    refs, skipped = expand_index(idx)
    assert refs == [("o1/r1", "main", "a.stix2"), ("o2/r2", "main", "b.stix2")]
    assert skipped == ["C"]


def test_build_consumes_index_plus_own_source(tmp_path, monkeypatch):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "sources.yaml").write_text(
        "indexes:\n  - repo: up/idx\n    path: indicators.yaml\n"
        "sources:\n  - name: mine\n    repo: me/r\n    branch: main\n    paths: [c.stix2]\n")
    index = (b"indicators:\n  - type: github\n    name: A\n"
             b"    github: {owner: o, repo: r, branch: main, path: a.stix2}\n")
    monkeypatch.setattr(cli, "resolve_sha", lambda r, b: "sha")
    monkeypatch.setattr(cli, "fetch_raw",
                        lambda repo, sha, path: index if path == "indicators.yaml"
                        else bundle_bytes([obj(1 if repo == "o/r" else 2)]))
    monkeypatch.chdir(tmp_path)
    cli.main(["build", "--build-date", "2026-06-13T00:00:00Z"])
    man = json.loads((tmp_path / "archive" / "manifest-1.json").read_text())
    assert {s["repo"] for s in man["sources"]} == {"up/idx", "o/r", "me/r"}


def test_e2e_build_twice_and_verify(tmp_path, monkeypatch, capsys):
    (tmp_path / "config").mkdir()
    (tmp_path / "config" / "sources.yaml").write_text(
        "sources:\n  - name: s\n    repo: x/y\n    paths: [f.json]\n")
    (tmp_path / "config" / "index.html.tmpl").write_text("version $version sha $sha256\n$deltas\n")
    upstream = {"data": bundle_bytes([obj(1), obj(2)])}
    monkeypatch.setattr(cli, "resolve_sha", lambda repo, branch: "deadbeef")
    monkeypatch.setattr(cli, "fetch_raw", lambda repo, sha, path: upstream["data"])

    def run(*argv):
        monkeypatch.chdir(tmp_path)
        cli.main([argv[0], "--build-date", "2026-06-11T00:00:00Z", *argv[1:]]
                 if argv[0] == "build" else list(argv))

    run("build")
    run("build")
    assert "no change" in capsys.readouterr().out

    upstream["data"] = bundle_bytes([obj(2, "changed.com"), obj(3)])
    run("build")
    meta = json.loads((tmp_path / "dist" / "v1" / "update.json").read_bytes())
    assert meta["version"] == 2
    assert (tmp_path / "dist" / "v1" / f"{meta['sha256']}.json").exists()
    assert (tmp_path / "dist" / "v1" / "deltas" / "delta-1-2.diff").exists()
    html = (tmp_path / "dist" / "v1" / "index.html").read_text()
    assert "version 2" in html and "delta-1-2.diff" in html and meta["sha256"] in html
    run("verify")
    assert "version 2 ok" in capsys.readouterr().out

    (tmp_path / "config" / "signed.yaml").write_text('sunset: "2027-01-01"\n')
    run("build")  # unchanged content, static field forces a version
    meta = json.loads((tmp_path / "dist" / "v1" / "update.json").read_bytes())
    assert meta["version"] == 3 and meta["sunset"] == "2027-01-01"
