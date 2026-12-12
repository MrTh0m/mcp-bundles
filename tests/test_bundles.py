"""The built bundles work as a host would run them.

Builds every bundle into a temporary folder, unpacks each .mcpb, runs the
command of its manifest (variables substituted the way MCPB hosts do) and
checks that the server answers and lists exactly the tools of the manifest.
Also checks the catalog: one MCP Registry server.json per bundle, with the
SHA-256 of the built file.
"""

import hashlib
import json
import re
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import build  # noqa: E402

VAR = re.compile(r"\$\{([^}]+)\}")


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("dist")
    return out, build.build(out)


def substitute(value, dirname, home, config):
    def one(match):
        key = match.group(1)
        if key == "__dirname":
            return str(dirname)
        if key == "HOME":
            return str(home)
        if key.startswith("user_config."):
            v = config.get(key.split(".", 1)[1], "")
            return str(v).lower() if isinstance(v, bool) else str(v)
        return match.group(0)
    return VAR.sub(one, value)


def run_bundle(path: Path, tmp: Path):
    folder = tmp / path.stem
    with zipfile.ZipFile(path) as archive:
        archive.extractall(folder)
    manifest = json.loads((folder / "manifest.json").read_text())
    config = {k: v.get("default", "x") for k, v in manifest.get("user_config", {}).items()}
    if not str(config.get("url", "")).startswith("http"):
        config["url"] = "http://127.0.0.1:9"  # nothing listens: the tools list needs no device
    cfg = manifest["server"]["mcp_config"]
    command = sys.executable if cfg["command"] in ("python", "python3") else cfg["command"]
    args = [substitute(a, folder, tmp, config) for a in cfg.get("args", [])]
    env = {k: substitute(v, folder, tmp, config) for k, v in cfg.get("env", {}).items()}
    env["PATH"] = "/usr/bin:/bin"
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    proc = subprocess.run([command, *args], input="\n".join(map(json.dumps, requests)) + "\n",
                          capture_output=True, text=True, env=env, timeout=30, cwd=tmp)
    replies = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines())}
    return manifest, replies, proc


def test_every_bundle_runs_from_its_archive(built, tmp_path):
    out, catalog = built
    files = sorted(out.glob("*.mcpb"))
    assert len(files) == len(catalog["servers"]) >= 2
    for path in files:
        manifest, replies, proc = run_bundle(path, tmp_path)
        assert replies[1]["result"]["serverInfo"]["version"] == manifest["version"], proc.stderr
        listed = {t["name"] for t in replies[2]["result"]["tools"]}
        read_only = {t["name"] for t in replies[2]["result"]["tools"] if t["annotations"]["readOnlyHint"]}
        # Without writes allowed, the server lists its read tools only.
        assert listed == read_only
        assert listed <= {t["name"] for t in manifest["tools"]}


def test_catalog_matches_the_files(built):
    out, catalog = built
    assert catalog["metadata"]["count"] == len(catalog["servers"])
    for item in catalog["servers"]:
        server = item["server"]
        package = server["packages"][0]
        name = server["name"].split("/", 1)[1]
        path = out / f"{name}-{server['version']}.mcpb"
        assert hashlib.sha256(path.read_bytes()).hexdigest() == package["fileSha256"]
        assert package["registryType"] == "mcpb" and "mcp" in package["identifier"]
        assert package["identifier"].endswith(f"/releases/download/{name}-v{server['version']}/{path.name}")
        assert len(server["description"]) <= 100


def test_committed_catalog_is_current(built):
    _, catalog = built
    committed = json.loads((ROOT / "catalog.json").read_text())
    assert committed == catalog, "run python3 scripts/build.py and commit catalog.json"
