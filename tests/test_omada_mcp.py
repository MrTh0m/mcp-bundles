"""Tests for gateway/servers/omada_mcp.py against a fake Omada controller.

The fake controller speaks the subset of the Open API the server uses:
/api/info, the client credentials token, sites, devices, clients, WAN,
WLANs, events and alerts, with pagination and token expiry.
"""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "bundles" / "omada" / "server" / "omada_mcp.py"
SHARED = ROOT / "shared"
sys.path.insert(0, str(SERVER.parent))
sys.path.insert(0, str(SHARED))

import omada_mcp as om  # noqa: E402

OID = "abc123"
SITE = "site1"
DEVICES = [
    {"mac": "AA-AA-AA-AA-AA-01", "name": "Gateway", "type": "gateway", "status": 1},
    {"mac": "AA-AA-AA-AA-AA-02", "name": "Switch", "type": "switch", "status": 1},
    {"mac": "AA-AA-AA-AA-AA-03", "name": "AP salon", "type": "ap", "status": 1, "ip": ""},
]
CLIENTS = [{"mac": f"BB-BB-BB-BB-BB-{i:02X}", "name": f"client{i}", "ip": f"192.168.0.{i}",
            "wireless": i % 2 == 0} for i in range(1, 151)]


class FakeController:
    def __init__(self, sites=None):
        self.sites = sites or [{"siteId": SITE, "name": "Maison"}]
        self.tokens = set()
        self.token_requests = 0
        self.expire_next = False
        self.seen = []
        handler = self._handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self):
        self.httpd.shutdown()

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, payload):
                data = json.dumps(payload).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def do_POST(self):
                url = urlparse(self.path)
                body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
                query = parse_qs(url.query)
                if url.path == "/openapi/authorize/token" and query.get("grant_type") == ["client_credentials"]:
                    fake.token_requests += 1
                    if body != {"omadacId": OID, "client_id": "cid", "client_secret": "secret"}:
                        return self._send({"errorCode": -44106, "msg": "Invalid client credentials."})
                    token = f"AT-{fake.token_requests}"
                    fake.tokens.add(token)
                    return self._send({"errorCode": 0, "result": {"accessToken": token, "expiresIn": 7200}})
                self._send({"errorCode": -1, "msg": "not found"})

            def do_GET(self):
                url = urlparse(self.path)
                query = {k: v[0] for k, v in parse_qs(url.query).items()}
                fake.seen.append((url.path, query))
                if url.path == "/api/info":
                    return self._send({"errorCode": 0, "result": {"omadacId": OID, "controllerVer": "5.15.24"}})
                auth = self.headers.get("Authorization", "")
                token = auth.removeprefix("AccessToken=")
                if fake.expire_next:
                    fake.expire_next = False
                    fake.tokens.discard(token)
                if token not in fake.tokens:
                    return self._send({"errorCode": -44112, "msg": "The access token has expired."})
                prefix = f"/openapi/v1/{OID}"
                path = url.path.removeprefix(prefix)
                s = f"/sites/{SITE}"
                routes = {
                    "/sites": fake.sites,
                    f"{s}/devices": DEVICES,
                    f"{s}/clients": CLIENTS,
                    f"{s}/logs/events": [{"msg": "event", "time": 1}],
                    f"{s}/logs/alerts": [{"msg": "alert", "time": 2}],
                    f"{s}/wireless-network/wlans/w1/ssids": [
                        {"name": "Maison", "security": 3, "pskSetting": {"securityKey": "supersecret"}}],
                }
                if path in routes:
                    rows = routes[path]
                    page, size = int(query.get("page", 1)), int(query.get("pageSize", 10))
                    data = rows[(page - 1) * size: page * size]
                    return self._send({"errorCode": 0, "result": {"totalRows": len(rows), "data": data}})
                single = {
                    f"{s}/wireless-network/wlans": [{"wlanId": "w1", "name": "Default"}],
                    f"{s}/gateways/AA-AA-AA-AA-AA-01/wan-status": [{"name": "WAN1", "status": 1}],
                    f"{s}/aps/AA-AA-AA-AA-AA-03": {"name": "AP salon", "channel": 36},
                    f"{s}/clients/BB-BB-BB-BB-BB-01": CLIENTS[0],
                    f"{s}/dashboard/overview-diagram": {"totalDeviceNum": 3},
                }
                if path in single:
                    return self._send({"errorCode": 0, "result": single[path]})
                self._send({"errorCode": -1001, "msg": "Invalid request parameters."})

        return Handler


@pytest.fixture
def controller():
    fake = FakeController()
    yield fake
    fake.close()


def tools_for(fake, **kwargs):
    client = om.OmadaClient(fake.url, "cid", "secret", kwargs.pop("omada_id", ""))
    return om.Tools(client, kwargs.pop("site", ""))


def call(fake, name, args=None, **kwargs):
    result = om.Server(tools_for(fake, **kwargs)).call_tool(name, args or {})
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


def test_omada_id_is_read_from_controller(controller):
    error, sites = call(controller, "list_sites")
    assert not error and sites == [{"siteId": SITE, "name": "Maison"}]


def test_pagination_reads_every_page(controller):
    error, clients = call(controller, "list_clients", {"limit": 1000})
    assert not error and len(clients) == 150
    pages = [q["page"] for p, q in controller.seen if p.endswith("/clients")]
    assert pages == ["1", "2"]


def test_client_filters(controller):
    _, wireless = call(controller, "list_clients", {"connection": "wireless", "limit": 1000})
    assert len(wireless) == 75 and all(c["wireless"] for c in wireless)
    _, found = call(controller, "list_clients", {"search": "192.168.0.42"})
    assert [c["name"] for c in found] == ["client42"]
    _, limited = call(controller, "list_clients", {"limit": 5})
    assert len(limited) == 5


def test_device_type_filter_and_details(controller):
    _, aps = call(controller, "list_devices", {"type": "ap"})
    assert [d["name"] for d in aps] == ["AP salon"]
    assert "ip" not in aps[0]  # empty values are dropped
    error, device = call(controller, "get_device", {"mac": "aa:aa:aa:aa:aa:03"})
    assert not error and device["details"]["channel"] == 36


def test_wan_events_alerts_overview(controller):
    _, wan = call(controller, "get_wan_status")
    assert wan[0]["wan"][0]["name"] == "WAN1"
    _, events = call(controller, "list_events", {"hours": 2})
    assert events[0]["msg"] == "event"
    query = next(q for p, q in controller.seen if p.endswith("/logs/events"))
    assert int(query["filters.endTime"]) - int(query["filters.startTime"]) == 2 * 3600 * 1000
    _, alerts = call(controller, "list_alerts")
    assert alerts[0]["msg"] == "alert"
    _, overview = call(controller, "get_site_overview")
    assert overview["overview"]["totalDeviceNum"] == 3 and "wifiError" in overview


def test_wifi_keys_are_hidden(controller):
    _, wlans = call(controller, "list_wifi_networks")
    ssid = wlans[0]["ssids"][0]
    assert ssid["name"] == "Maison"
    assert ssid["pskSetting"]["securityKey"] == "<hidden>"
    assert "supersecret" not in json.dumps(wlans)


def test_expired_token_is_renewed_once(controller):
    tools = tools_for(controller)
    server = om.Server(tools)
    assert not server.call_tool("list_sites", {})["isError"]
    controller.expire_next = True
    assert not server.call_tool("list_sites", {})["isError"]
    assert controller.token_requests == 2


def test_wrong_credentials_are_reported(controller):
    client = om.OmadaClient(controller.url, "cid", "wrong")
    result = om.Server(om.Tools(client)).call_tool("list_sites", {})
    assert result["isError"] and "authentication refused" in result["content"][0]["text"]


def test_site_resolution():
    fake = FakeController([{"siteId": SITE, "name": "Maison"}, {"siteId": "s2", "name": "Bureau"}])
    try:
        error, text = call(fake, "list_devices")
        assert error and "Maison" in text and "Bureau" in text
        error, devices = call(fake, "list_devices", {"site": "maison"})
        assert not error and len(devices) == 3
        error, devices = call(fake, "list_devices", site="Maison")
        assert not error and len(devices) == 3
        error, text = call(fake, "list_devices", {"site": "nope"})
        assert error and "unknown site" in text
    finally:
        fake.close()


def test_invalid_mac_and_unknown_tool(controller):
    error, text = call(controller, "get_client", {"mac": "../../sites"})
    assert error and "invalid MAC" in text
    error, text = call(controller, "delete_everything")
    assert error and "unknown tool" in text
    assert not any(".." in p for p, _ in controller.seen)


def test_tools_are_all_read_only():
    names = {t["name"] for t in om.TOOLS}
    assert len(names) == len(om.TOOLS)
    for tool in om.TOOLS:
        assert tool["annotations"]["readOnlyHint"] is True
        assert hasattr(om.Tools, "tool_" + tool["name"])
    # Only GET requests reach the Open API, apart from the token request.
    source = SERVER.read_text()
    assert source.count('"POST"') == 1 and '"PUT"' not in source and '"DELETE"' not in source


def test_stdio_end_to_end(controller):
    env = dict(os.environ, PYTHONPATH=str(SHARED), OMADA_URL=controller.url, OMADA_CLIENT_ID="cid", OMADA_CLIENT_SECRET="secret")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_sites", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 4, "method": "server/discover"},
    ]
    proc = subprocess.run([sys.executable, str(SERVER)], input="\n".join(json.dumps(r) for r in requests) + "\n",
                          capture_output=True, text=True, env=env, timeout=30)
    replies = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines())}
    assert replies[1]["result"]["protocolVersion"] == "2025-06-18"
    assert len(replies[2]["result"]["tools"]) == len(om.TOOLS)
    assert json.loads(replies[3]["result"]["content"][0]["text"])[0]["name"] == "Maison"
    assert replies[4]["error"]["code"] == -32601  # handshake era: the bridge translates
    assert "secret" not in proc.stderr


def test_missing_settings_exit_with_message():
    env = {k: v for k, v in os.environ.items() if not k.startswith("OMADA_")}
    env["PYTHONPATH"] = str(SHARED)
    proc = subprocess.run([sys.executable, str(SERVER)], input="", capture_output=True, text=True, env=env, timeout=30)
    assert proc.returncode == 2 and "OMADA_URL" in proc.stderr
