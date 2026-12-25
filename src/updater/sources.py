import os
import re
from dataclasses import dataclass
from pathlib import Path

import requests
import yaml

_API = "https://api.github.com"
_RAW = "https://raw.githubusercontent.com"


@dataclass(frozen=True)
class Source:
    name: str
    repo: str
    branch: str
    paths: list


def load_sources(path: Path) -> list[Source]:
    data = yaml.safe_load(path.read_text()) or {}
    return [Source(s["name"], s["repo"], s.get("branch", "main"), list(s["paths"]))
            for s in data.get("sources", [])]


@dataclass(frozen=True)
class Index:
    repo: str
    branch: str
    path: str


def load_indexes(path: Path) -> list[Index]:
    data = yaml.safe_load(path.read_text()) or {}
    return [Index(i["repo"], i.get("branch", "main"), i["path"])
            for i in data.get("indexes", [])]


def expand_index(data: bytes):
    """Expand an mvt-style indicators.yaml into (repo, branch, path) refs."""
    doc = yaml.safe_load(data) or {}
    refs, skipped = [], []
    for e in doc.get("indicators", []):
        g = e.get("github")
        if e.get("type") == "github" and g:
            refs.append((f"{g['owner']}/{g['repo']}", g.get("branch", "main"), g["path"]))
        else:
            skipped.append(e.get("name") or e.get("type") or "?")
    return refs, skipped


@dataclass
class Exclusions:
    ids: set
    values: set

    def excludes(self, obj: dict) -> bool:
        if obj.get("id") in self.ids:
            return True
        # exact match against the object's name or any quoted literal in its pattern
        literals = set(re.findall(r"'([^']*)'", obj.get("pattern", "")))
        literals.add(obj.get("name"))
        return bool(literals & self.values)


def load_exclusions(path: Path) -> Exclusions:
    data = yaml.safe_load(path.read_text()) if path.exists() else None
    entries = (data or {}).get("exclusions", [])
    return Exclusions(ids={e["id"] for e in entries if "id" in e},
                      values={e["value"] for e in entries if "value" in e})


def _headers() -> dict:
    h = {"Accept": "application/vnd.github+json", "User-Agent": "bugbane-updater"}
    if token := os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_TOKEN"):
        h["Authorization"] = f"Bearer {token}"
    return h


def resolve_sha(repo: str, branch: str) -> str:
    r = requests.get(f"{_API}/repos/{repo}/commits/{branch}", headers=_headers(), timeout=30)
    r.raise_for_status()
    return r.json()["sha"]


def fetch_raw(repo: str, sha: str, path: str) -> bytes:
    r = requests.get(f"{_RAW}/{repo}/{sha}/{path}",
                     headers={"User-Agent": "bugbane-updater"}, timeout=60)
    r.raise_for_status()
    return r.content
