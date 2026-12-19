"""Tests for the generated Omada bundles (shared/omada_openapi.py and the
tools.json of each family) against the fake controller of test_omada_mcp."""

import json
import os
import subprocess
import sys
from pathlib import Path

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "shared"))
sys.path.insert(0, str(Path(__file__).parent))

import omada_openapi as oa  # noqa: E402
from test_omada_mcp import OID, SITE, FakeController  # noqa: E402

FAMILIES = sorted(p.parent.parent for p in ROOT.glob("bundles/omada-*/server/tools.json"))
NETWORK = ROOT / "bundles" / "omada-network" / "server"


@pytest.fixture
def controller():
    fake = FakeController()
    yield fake
    fake.close()


def tools_for(fake, allow_write=False):
    client = oa.OmadaClient(fake.url, "cid", "secret", allow_write=allow_write)
    return oa.Tools(client, oa.load_operations(NETWORK / "tools.json"))


def call(fake, name, args=None, allow_write=False):
    tools = tools_for(fake, allow_write)
    result = oa.server(tools, {"name": "t", "version": "1"}, "", "t").call_tool(name, args or {})
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


@pytest.mark.parametrize("family", FAMILIES, ids=lambda p: p.name)
def test_generated_tools_are_sound(family):
    ops = oa.load_operations(family / "server" / "tools.json")
    names = [op["name"] for op in ops]
    assert len(names) == len(set(names)) and 20 <= len(ops) <= 200
    for op in ops:
        assert len(op["name"]) <= 64 and op["name"].replace("_", "").isalnum()
        assert op["method"] == "GET" or not op["read"] or op["method"] == "POST"
        assert op["path"].startswith("/") and ".." not in op["path"]
        tool = oa.mcp_tool(op)
        jsonschema.Draft7Validator.check_schema(tool["inputSchema"])
        assert tool["annotations"]["readOnlyHint"] is op["read"]
        if op["method"] == "DELETE":
            assert tool["annotations"]["destructiveHint"] is True


def test_read_only_lists_only_reads(controller):
    tools = tools_for(controller)
    names = {t["name"] for t in tools.list()}
    assert "get_lan_network_list" in names and "modify_lan_network" not in names
    error, text = call(controller, "modify_lan_network", {"networkId": "n1", "body": {"name": "x"}})
    assert error and "unknown tool" in text
    client = oa.OmadaClient(controller.url, "cid", "secret")
    with pytest.raises(oa.OmadaError, match="read-only"):
        client.request("PATCH", f"/sites/{SITE}/lan-networks/n1", body={})
    assert controller.writes == []


def test_reads_resolve_site_and_pages(controller):
    error, result = call(controller, "get_lan_network_list", {"site": "maison"})
    # The fake controller has no LAN networks: it answers an API error.
    assert error and "Invalid request parameters" in result
    path, query = controller.seen[-1]
    assert path == f"/openapi/v1/{OID}/sites/{SITE}/lan-networks" and query == {"page": "1", "pageSize": "100"}


def test_writes_with_path_params_and_body(controller):
    body = {"name": "IoT", "vlan": 30}
    error, text = call(controller, "modify_lan_network", {"networkId": "n1", "body": body}, allow_write=True)
    assert error and "'confirm'" in text
    error, result = call(controller, "modify_lan_network", {"networkId": "n1", "body": body, "confirm": "n1"},
                         allow_write=True)
    assert not error and result["ok"] is True
    error, _ = call(controller, "delete_port_forwarding", {"portForwardingId": "pf1", "confirm": "pf1"},
                    allow_write=True)
    assert not error
    assert controller.writes == [("PATCH", f"/sites/{SITE}/lan-networks/n1", body),
                                 ("DELETE", f"/sites/{SITE}/nat/port-forwardings/pf1", None)]


def test_path_parameters_are_checked(controller):
    error, text = call(controller, "get_lan_network", {"networkId": "../../authorize"})
    assert error and "invalid networkId" in text
    error, text = call(controller, "get_lan_network", {})
    assert error and "missing argument" in text
    error, text = call(controller, "get_osw_vlan_if", {"switchMac": "nope"})
    assert error and "invalid MAC" in text


def test_stdio_end_to_end(controller):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "shared"), OMADA_URL=controller.url,
               OMADA_CLIENT_ID="cid", OMADA_CLIENT_SECRET="secret")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    for allow, expected in (("false", "reads"), ("true", "all")):
        proc = subprocess.run([sys.executable, str(NETWORK / "omada_network_mcp.py")],
                              input="\n".join(json.dumps(r) for r in requests) + "\n",
                              capture_output=True, text=True, env={**env, "OMADA_ALLOW_WRITE": allow}, timeout=30)
        replies = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines())}
        ops = oa.load_operations(NETWORK / "tools.json")
        count = sum(op["read"] for op in ops) if expected == "reads" else len(ops)
        assert len(replies[2]["result"]["tools"]) == count
        assert "secret" not in proc.stderr


def test_write_guards(controller, monkeypatch):
    ops = {op["name"]: op for op in oa.load_operations(NETWORK / "tools.json")}
    wan = oa.mcp_tool(ops["modify_wan_ports_config"])
    assert "Internet" in wan["description"] and "confirm" in wan["inputSchema"]["required"]
    assert "maintenance window" in wan["description"]
    dns = oa.mcp_tool(ops["modify_dns_proxy"])
    assert "EFFECT:" in dns["description"] and "confirm" not in dns["inputSchema"]["properties"]
    tools = oa.Tools(oa.OmadaClient(controller.url, "cid", "secret", allow_write=True),
                     list(ops.values()), window=oa.guards.Window("01:00-06:00"))
    server = oa.server(tools, {"name": "t", "version": "1"}, "", "t")
    monkeypatch.setattr(oa.guards.Window, "now_minutes", lambda self: 15 * 60)
    args = {"body": {}, "confirm": "modify_wan_ports_config"}
    result = server.call_tool("modify_wan_ports_config", args)
    assert result["isError"] and "maintenance window" in result["content"][0]["text"]
    monkeypatch.setattr(oa.guards.Window, "now_minutes", lambda self: 2 * 60)
    assert not server.call_tool("modify_wan_ports_config", args)["isError"]
    assert len(controller.writes) == 1
