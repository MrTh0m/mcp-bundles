#!/usr/bin/env python3
"""Prepare the bundles of catalog.json for the official MCP Registry (run by the CI).

The bundles are published at https://registry.modelcontextprotocol.io under
the namespace fr.nidobyte, proved by the public key at
https://nidobyte.fr/.well-known/mcp-registry-auth. The servers of servers/ are
not published: they belong to their authors.

For each bundle of the catalog, this writes <out>/<name>.json, the server.json
to publish, when its version is not in the registry yet. A published version
never changes, so a version already there (even deprecated or deleted) is
skipped. A bundle with "registry": false in its catalog.json is left out. The registry keeps only the "_meta" key
io.modelcontextprotocol.registry/publisher-provided (4 KB at most): the
catalog extras (changelog, labels) stay in catalog.json.

    python3 scripts/registry.py --check       check the entries, no network
    python3 scripts/registry.py --out DIR     write the server.json files to publish

The CI then runs, with the private key in MCP_PRIVATE_KEY:
    mcp-publisher login http --domain nidobyte.fr
    mcp-publisher publish DIR/<name>.json      (for each file)
"""

from __future__ import annotations

import argparse
import json
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REGISTRY = "https://registry.modelcontextprotocol.io"
NAMESPACE = "fr.nidobyte"
DOMAIN = "nidobyte.fr"
META_KEY = "io.github.mrth0m.mcp-bundles"
PUBLISHER_KEY = "io.modelcontextprotocol.registry/publisher-provided"
MAX_PUBLISHER = 4096


def registry_entries() -> list[dict]:
    """The server.json of each bundle, as it goes to the registry."""
    catalog = json.loads((ROOT / "catalog.json").read_text(encoding="utf-8"))
    entries = []
    for item in catalog["servers"]:
        server = dict(item["server"])
        if not any(p.get("registryType") == "mcpb" for p in server.get("packages") or []):
            continue  # packages and remotes of servers/: not ours to publish
        name = server["name"]
        if not name.startswith(NAMESPACE + "/"):
            raise SystemExit(f"{name}: a bundle is published under {NAMESPACE}/")
        if len(server["description"]) > 100:
            raise SystemExit(f"{name}: the registry accepts 100 characters of description at most")
        for package in server["packages"]:
            if "mcp" not in package["identifier"] or not package.get("fileSha256"):
                raise SystemExit(f"{name}: an mcpb package needs 'mcp' in its URL and its fileSha256")
        meta = (item.get("_meta") or {}).get(META_KEY) or {}
        if meta.get("registry") is False:
            continue  # kept out of the registry for now ("registry": false in its catalog.json)
        provided = {k: meta[k] for k in ("summary_fr",) if meta.get(k)}
        if provided:
            if len(json.dumps(provided, separators=(",", ":")).encode()) > MAX_PUBLISHER:
                raise SystemExit(f"{name}: publisher-provided metadata over {MAX_PUBLISHER} bytes")
            server["_meta"] = {PUBLISHER_KEY: {META_KEY: provided}}
        entries.append(server)
    return entries


def published(name: str, version: str) -> bool:
    url = (f"{REGISTRY}/v0.1/servers/{urllib.parse.quote(name, safe='')}"
           f"/versions/{urllib.parse.quote(version, safe='')}?include_deleted=true")
    try:
        with urllib.request.urlopen(url, timeout=30):
            return True
    except urllib.error.HTTPError as err:
        if err.code == 404:
            return False
        raise SystemExit(f"{name} {version}: the registry answered HTTP {err.code}") from None


def released(url: str) -> bool:
    request = urllib.request.Request(url, method="HEAD")
    try:
        with urllib.request.urlopen(request, timeout=30):
            return True
    except urllib.error.HTTPError:
        return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="check the entries only (no network)")
    parser.add_argument("--out", help="folder for the server.json files to publish")
    args = parser.parse_args()
    entries = registry_entries()
    if args.check:
        print(f"{len(entries)} bundle(s) ready for the registry under {NAMESPACE}/")
        return 0
    if not args.out:
        parser.error("--out or --check")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    todo = 0
    for server in entries:
        name, version = server["name"], server["version"]
        if published(name, version):
            print(f"{name} {version}: already in the registry")
            continue
        package = server["packages"][0]["identifier"]
        if not released(package):
            raise SystemExit(f"{name} {version}: {package} is not downloadable, publish the release first")
        path = out / (name.split("/", 1)[1] + ".json")
        path.write_text(json.dumps(server, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        print(f"{name} {version}: to publish ({path.name})")
        todo += 1
    print(f"{todo} version(s) to publish")
    return 0


if __name__ == "__main__":
    sys.exit(main())
