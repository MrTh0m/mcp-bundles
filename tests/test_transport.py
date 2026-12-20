"""The rules of GUIDELINES.md section 5 (connections to the device), checked
on every bundle, so a new server cannot quietly skip them."""

import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SOURCES = sorted([*ROOT.glob("bundles/*/server/*.py"), *ROOT.glob("shared/*.py")])
MANIFESTS = sorted(ROOT.glob("bundles/*/manifest.json"))
UNVERIFIED = re.compile(r"CERT_NONE|check_hostname\s*=\s*False|_create_unverified_context|verify_mode\s*=")


@pytest.mark.parametrize("path", [p for p in SOURCES if p.name != "tls.py"], ids=lambda p: str(p.relative_to(ROOT)))
def test_no_unverified_tls_outside_the_shared_module(path):
    found = [line.strip() for line in path.read_text(encoding="utf-8").splitlines() if UNVERIFIED.search(line)]
    assert not found, f"use tls.client() from shared/tls.py instead: {found}"


@pytest.mark.parametrize("path", MANIFESTS, ids=lambda p: p.parent.name)
def test_certificate_settings(path):
    manifest = json.loads(path.read_text(encoding="utf-8"))
    config = manifest.get("user_config") or {}
    if "verify_ssl" not in config:
        return
    assert config["verify_ssl"].get("default") is True, "verify_ssl must be on by default"
    assert "cert_fingerprint" in config, "a server with verify_ssl also offers cert_fingerprint (pinning)"
    env = manifest["server"]["mcp_config"].get("env") or {}
    assert "${user_config.cert_fingerprint}" in env.values()
    french = json.loads((path.parent / "mcpb-resources" / "fr-FR.json").read_text(encoding="utf-8"))
    assert "cert_fingerprint" in (french.get("user_config") or {})
    server = next(path.parent.glob("server/*.py")).read_text(encoding="utf-8")
    shared = (ROOT / "shared" / "omada_openapi.py").read_text(encoding="utf-8") if "omada_openapi" in server else ""
    assert "tls.parse_flag(" in server + shared and "CERT_FINGERPRINT" in server + shared
