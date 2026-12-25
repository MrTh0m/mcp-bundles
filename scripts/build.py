#!/usr/bin/env python3
"""Build the MCP bundles of this repository and its catalog.

For each bundles/<name>/ folder:
  * copies the shared modules (shared/*.py) the server imports next to its code, so a
    bundle is self-contained;
  * fills the "tools" list of manifest.json from the server code (TOOLS and,
    when present, WRITE_TOOLS), so the manifest cannot drift from the code;
  * checks the manifest against the MCPB schema and that the server reports
    the same version as the manifest;
  * adds bundles/<name>/catalog.json, when present, to the "_meta" of its
    catalog entry only (it is not packed);
  * writes dist/<name>-<version>.mcpb, a reproducible zip: the same sources
    always give the same bytes, hence the same SHA-256.

Each servers/<name>/server.json describes a server that is not a bundle: a
pypi or npm package, or a remote. It is checked against the server.json
schema and copied as is.

Then it writes catalog.json: the list of servers in the shape of the MCP
Registry API (GET /v0.1/servers): one server.json per bundle, with an "mcpb"
package that points to the GitHub release asset and carries its SHA-256,
then the servers of servers/. The "_meta" of each server.json moves to its
catalog entry, as in the registry API.

It also writes tools.json: the tools of each bundle (name, title,
description, read or write, whether it asks for "confirm"), for the pages
that list them; it is not used by the gateway and not packed.

    python3 scripts/build.py            build everything, rewrite catalog.json and tools.json
    python3 scripts/build.py --check    fail when catalog.json or tools.json is not up to date

Needs jsonschema (pip install jsonschema) for the schema checks.
"""

from __future__ import annotations

import argparse
import hashlib
import importlib.util
import json
import re
import shutil
import sys
import tempfile
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPO = "https://github.com/nidobyte-fr/mcp-bundles"
NAMESPACE = "io.github.nidobyte-fr"  # servers/ (not published in the MCP Registry)
# Bundles: the namespace they are published under in the official MCP Registry
# (proved by https://nidobyte.fr/.well-known/mcp-registry-auth).
BUNDLE_NAMESPACE = "fr.nidobyte"
# Every entry was once listed under this namespace: kept in formerNames, so
# the servers installed under it still find their entry.
FORMER_NAMESPACE = "io.github.mrth0m"
META_KEY = "fr.nidobyte.mcp-bundles"
SERVER_SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-12-11/server.schema.json"
ZIP_DATE = (1980, 1, 1, 0, 0, 0)
IGNORED = {"__pycache__", ".DS_Store", "catalog.json"}


def release_tag(name: str, version: str) -> str:
    return f"{name}-v{version}"


def asset_name(name: str, version: str) -> str:
    return f"{name}-{version}.mcpb"


def asset_url(name: str, version: str) -> str:
    return f"{REPO}/releases/download/{release_tag(name, version)}/{asset_name(name, version)}"


def load_module(path: Path):
    sys.path.insert(0, str(path.parent))
    try:
        spec = importlib.util.spec_from_file_location(path.stem, path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    finally:
        sys.path.remove(str(path.parent))
        for name in ("mcp_stdio", path.stem):
            sys.modules.pop(name, None)


def validate(document: dict, schema_file: str, what: str) -> None:
    import jsonschema

    schema = json.loads((ROOT / "schemas" / schema_file).read_text(encoding="utf-8"))
    try:
        jsonschema.validate(document, schema)
    except jsonschema.ValidationError as err:
        raise SystemExit(f"{what}: {err.message} (at {'/'.join(map(str, err.absolute_path))})") from None


def stage(bundle: Path, into: Path) -> dict:
    """Copy a bundle and the shared modules; return its finished manifest."""
    shutil.copytree(bundle, into, ignore=shutil.ignore_patterns(*IGNORED))
    manifest = json.loads((into / "manifest.json").read_text(encoding="utf-8"))
    # Only the shared modules the server imports, directly or through another
    # shared module: a bundle does not change when an unrelated one is added.
    available = {p.stem: p for p in (ROOT / "shared").glob("*.py")}
    todo, copied = [into / manifest["server"]["entry_point"]], set()
    while todo:
        source = todo.pop().read_text(encoding="utf-8")
        for name in re.findall(r"^\s*(?:import|from)\s+(\w+)", source, re.M):
            if name in available and name not in copied:
                copied.add(name)
                shutil.copy2(available[name], into / "server" / available[name].name)
                todo.append(available[name])
    entry = into / manifest["server"]["entry_point"]
    module = load_module(entry)
    tools = list(getattr(module, "TOOLS", [])) + list(getattr(module, "WRITE_TOOLS", []))
    manifest["tools"] = [{"name": t["name"], "description": t["description"]} for t in tools]
    INDEX[manifest["name"]] = [tool_entry(t) for t in tools]
    manifest["tools_generated"] = False
    reported = getattr(module, "SERVER_INFO", {}).get("version")
    if reported != manifest["version"]:
        raise SystemExit(f"{bundle.name}: the server reports version {reported}, the manifest {manifest['version']}")
    validate(manifest, "mcpb-manifest-v0.3.schema.json", f"{bundle.name}/manifest.json")
    (into / "manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return manifest


INDEX: dict[str, list[dict]] = {}


def tool_entry(tool: dict) -> dict:
    """A tool as listed in tools.json."""
    notes = tool.get("annotations") or {}
    props = (tool.get("inputSchema") or {}).get("properties") or {}
    return {"name": tool["name"], "title": tool.get("title") or notes.get("title") or "",
            "description": tool["description"], "read": bool(notes.get("readOnlyHint")),
            "destructive": bool(notes.get("destructiveHint")), "confirm": "confirm" in props}


def pack(folder: Path, target: Path) -> str:
    """Reproducible zip of a folder; returns its SHA-256.

    Files are stored without compression: deflate output depends on the zlib
    build (zlib, zlib-ng...), so a compressed archive would not have the same
    SHA-256 on every machine. Bundles are small text files."""
    files = sorted(p for p in folder.rglob("*") if p.is_file() and not (set(p.parts) & IGNORED))
    with zipfile.ZipFile(target, "w", zipfile.ZIP_STORED) as archive:
        for path in files:
            info = zipfile.ZipInfo(path.relative_to(folder).as_posix(), ZIP_DATE)
            info.external_attr = 0o644 << 16
            info.compress_type = zipfile.ZIP_STORED
            archive.writestr(info, path.read_bytes())
    return hashlib.sha256(target.read_bytes()).hexdigest()


def catalog_entry(manifest: dict, sha256: str, folder: str) -> dict:
    meta = (manifest.get("_meta") or {}).get(META_KEY, {})
    name, version = manifest["name"], manifest["version"]
    server = {
        "$schema": SERVER_SCHEMA,
        "name": f"{BUNDLE_NAMESPACE}/{name}",
        "title": manifest.get("display_name") or name,
        "description": meta.get("summary") or manifest["description"][:100],
        "version": version,
        "repository": {"url": REPO, "source": "github", "subfolder": folder},
        "websiteUrl": manifest.get("homepage") or REPO,
        "packages": [{
            "registryType": "mcpb",
            "identifier": asset_url(name, version),
            "version": version,
            "fileSha256": sha256,
            "transport": {"type": "stdio"},
        }],
    }
    validate(server, "server.schema.json", f"catalog entry {name}")
    extra = {k: v for k, v in meta.items() if k != "summary"}
    # Catalog-only extras (not in the bundle, so they never change its bytes).
    extra.update(json.loads((ROOT / folder / "catalog.json").read_text(encoding="utf-8"))
                 if (ROOT / folder / "catalog.json").exists() else {})
    changelog = extra.get("changelog") or []
    if not changelog or changelog[0].get("version") != version:
        raise SystemExit(f"{folder}/catalog.json: the changelog must start with version {version} "
                         "(newest first, with en and fr notes)")
    for item in changelog:
        if not (item.get("version") and item.get("en") and item.get("fr")):
            raise SystemExit(f"{folder}/catalog.json: every changelog item needs version, en and fr")
    extra["tools"] = len(manifest.get("tools") or [])
    extra["formerNames"] = [f"{FORMER_NAMESPACE}/{name}"]
    return {"server": server, "_meta": {META_KEY: extra}}


def build(out: Path) -> dict:
    out.mkdir(parents=True, exist_ok=True)
    servers = []
    with tempfile.TemporaryDirectory() as tmp:
        for bundle in sorted((ROOT / "bundles").iterdir()):
            if not (bundle / "manifest.json").exists():
                continue
            staged = Path(tmp) / bundle.name
            manifest = stage(bundle, staged)
            target = out / asset_name(manifest["name"], manifest["version"])
            sha256 = pack(staged, target)
            servers.append(catalog_entry(manifest, sha256, f"bundles/{bundle.name}"))
            print(f"{target.name}  {sha256}")
    for path in sorted((ROOT / "servers").glob("*/server.json")):
        servers.append(server_entry(path))
    return {"servers": servers, "metadata": {"count": len(servers)}}


def server_entry(path: Path) -> dict:
    """Catalog entry of a server.json of servers/ (package or remote)."""
    server = json.loads(path.read_text(encoding="utf-8"))
    folder = path.parent.name
    validate(server, "server.schema.json", f"servers/{folder}/server.json")
    if server["name"] != f"{NAMESPACE}/{folder}":
        raise SystemExit(f"servers/{folder}/server.json: name must be {NAMESPACE}/{folder}")
    if len(server["description"]) > 100:
        raise SystemExit(f"servers/{folder}/server.json: description longer than 100 characters")
    if not server.get("packages") and not server.get("remotes"):
        raise SystemExit(f"servers/{folder}/server.json: no package and no remote")
    for package in server.get("packages") or []:
        if package.get("registryType") not in ("pypi", "npm"):
            raise SystemExit(f"servers/{folder}/server.json: only pypi and npm packages here, bundles go in bundles/")
        if package.get("version") != server["version"]:
            raise SystemExit(f"servers/{folder}/server.json: the package version must be the server version")
    meta = server.pop("_meta", {})
    meta.setdefault(META_KEY, {})["formerNames"] = [f"{FORMER_NAMESPACE}/{folder}"]
    return {"server": server, "_meta": meta}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--check", action="store_true", help="fail when catalog.json is not up to date")
    parser.add_argument("--out", default=str(ROOT / "dist"), help="where to write the .mcpb files")
    args = parser.parse_args()
    catalog = build(Path(args.out))
    files = {ROOT / "catalog.json": json.dumps(catalog, indent=2, ensure_ascii=False) + "\n",
             ROOT / "tools.json": json.dumps({"bundles": dict(sorted(INDEX.items()))}, indent=1,
                                             ensure_ascii=False) + "\n"}
    if args.check:
        stale = [p.name for p, text in files.items() if not p.exists() or p.read_text(encoding="utf-8") != text]
        if stale:
            print(f"{', '.join(stale)} not up to date: run python3 scripts/build.py and commit", file=sys.stderr)
            return 1
        print("catalog.json and tools.json are up to date")
        return 0
    for path, text in files.items():
        path.write_text(text, encoding="utf-8")
    print(f"catalog.json: {len(catalog['servers'])} server(s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
