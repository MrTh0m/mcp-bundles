#!/usr/bin/env python3
"""Publish the bundles of catalog.json as GitHub releases (run by the CI).

For each bundle of the catalog:
  * no release <name>-v<version> yet: create it with the built .mcpb;
  * a release exists: its asset must have the SHA-256 of the catalog. A
    different file means the sources changed without a new version: the
    job fails, so a published version never changes under its users.

Uses the GitHub CLI (gh) with GH_TOKEN. Run scripts/build.py first.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def gh(*args: str, check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(["gh", *args], cwd=ROOT, capture_output=True, text=True, check=check)


def main() -> int:
    catalog = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))
    failed = False
    for item in catalog["servers"]:
        server = item["server"]
        package = (server.get("packages") or [{}])[0]
        if package.get("registryType") != "mcpb":
            continue  # packages and remotes have no release here
        name = server["name"].split("/", 1)[1]
        version = server["version"]
        tag = f"{name}-v{version}"
        asset = ROOT / "dist" / f"{name}-{version}.mcpb"
        if gh("release", "view", tag, check=False).returncode != 0:
            notes = f"{server['title']} {version}\n\n{server['description']}\n\nSHA-256: `{package['fileSha256']}`"
            gh("release", "create", tag, str(asset), "--title", f"{server['title']} {version}", "--notes", notes)
            print(f"{tag}: released")
            continue
        with tempfile.TemporaryDirectory() as tmp:
            gh("release", "download", tag, "--pattern", asset.name, "--dir", tmp)
            sha = hashlib.sha256((Path(tmp) / asset.name).read_bytes()).hexdigest()
        if sha != package["fileSha256"]:
            print(f"{tag}: the published file differs from the sources: raise the version of {name}", file=sys.stderr)
            failed = True
        else:
            print(f"{tag}: already released, unchanged")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
