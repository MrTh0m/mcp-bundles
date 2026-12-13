"""Tests for the Omada server against a fake Omada controller.

The fake controller speaks the subset of the Open API the server uses:
/api/info, the client credentials token, sites, devices, clients, WAN,
WLANs, events and alerts, with pagination and token expiry; it records the
changes (POST, PUT, PATCH, DELETE) it receives.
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
        self.writes = []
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
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                query = parse_qs(url.query)
                if url.path.startswith("/openapi/v"):
                    return self._write("POST", url, body)
                if url.path == "/openapi/authorize/token" and query.get("grant_type") == ["client_credentials"]:
                    fake.token_requests += 1
                    if body != {"omadacId": OID, "client_id": "cid", "client_secret": "secret"}:
                        return self._send({"errorCode": -44106, "msg": "Invalid client credentials."})
                    token = f"AT-{fake.token_requests}"
                    fake.tokens.add(token)
                    return self._send({"errorCode": 0, "result": {"accessToken": token, "expiresIn": 7200}})
                self._send({"errorCode": -1, "msg": "not found"})

            def _write(self, method, url, body):
                if self.headers.get("Authorization", "").removeprefix("AccessToken=") not in fake.tokens:
                    return self._send({"errorCode": -44112, "msg": "The access token has expired."})
                path = url.path.removeprefix(f"/openapi/v1/{OID}")
                fake.writes.append((method, path, body))
                if path.endswith("/fail"):
                    return self._send({"errorCode": -1001, "msg": "Invalid request parameters."})
                return self._send({"errorCode": 0, "msg": "Success."})

            def _other(self, method):
                length = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(length)) if length else None
                return self._write(method, urlparse(self.path), body)

            def do_PUT(self):
                self._other("PUT")

            def do_PATCH(self):
                self._other("PATCH")

            def do_DELETE(self):
                self._other("DELETE")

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
                        {"ssidId": "s1", "name": "Maison", "security": 3, "pskSetting": {"securityKey": "supersecret"}},
                        {"ssidId": "s2", "name": "Invités", "security": 3}],
                    f"{s}/lan-profiles": [{"id": "p1", "name": "All"}],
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
    client = om.OmadaClient(fake.url, "cid", "secret", kwargs.pop("omada_id", ""),
                            allow_write=kwargs.pop("allow_write", False))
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


def test_tool_lists_and_annotations():
    names = [t["name"] for t in om.TOOLS + om.WRITE_TOOLS]
    assert len(names) == len(set(names))
    for tool in om.TOOLS:
        assert tool["annotations"]["readOnlyHint"] is True
        assert hasattr(om.Tools, "tool_" + tool["name"])
    for tool in om.WRITE_TOOLS:
        assert tool["annotations"]["readOnlyHint"] is False
        assert hasattr(om.Tools, "tool_" + tool["name"])
    assert {t["name"] for t in om.WRITE_TOOLS} >= {"block_client", "reboot_device", "set_switch_port", "api_request"}


def test_read_only_server_refuses_every_change(controller):
    tools = om.Server(tools_for(controller)).tools
    assert not {t["name"] for t in tools} & {t["name"] for t in om.WRITE_TOOLS}
    error, text = call(controller, "block_client", {"mac": "BB-BB-BB-BB-BB-01"})
    assert error and "unknown tool" in text
    # Even a direct call on the client is refused before reaching the controller.
    client = om.OmadaClient(controller.url, "cid", "secret")
    with pytest.raises(om.OmadaError, match="read-only"):
        client.request("POST", f"/sites/{SITE}/clients/BB-BB-BB-BB-BB-01/block")
    assert controller.writes == []


def test_write_tools(controller):
    def ok(name, args):
        error, result = call(controller, name, args, allow_write=True)
        assert not error, result
        return result

    c, d, sw = "BB-BB-BB-BB-BB-01", "AA-AA-AA-AA-AA-03", "AA-AA-AA-AA-AA-02"
    ok("block_client", {"mac": "bb:bb:bb:bb:bb:01"})
    ok("unblock_client", {"mac": c})
    ok("reconnect_client", {"mac": c})
    ok("rename_client", {"mac": c, "name": "Télé"})
    ok("set_client_rate_limit", {"mac": c, "download_mbps": 50})
    ok("set_client_rate_limit", {"mac": c})
    ok("reboot_device", {"mac": d})
    ok("locate_device", {"mac": d, "enable": False})
    ok("upgrade_device_firmware", {"mac": d})
    ok("set_site_leds", {"enable": False})
    assert "disabled" in ok("set_ssid_enabled", {"ssid": "invités", "enable": False})["action"]
    ok("set_switch_port", {"mac": sw, "port": 5, "poe": False, "name": "Caméra"})
    ok("power_cycle_poe", {"mac": sw, "ports": [5, 6]})
    ok("scan_rogue_aps", {})
    ok("api_request", {"method": "DELETE", "path": f"/sites/{SITE}/reboot-schedules/r1"})
    p = f"/sites/{SITE}"
    assert controller.writes == [
        ("POST", f"{p}/clients/{c}/block", None),
        ("POST", f"{p}/clients/{c}/unblock", None),
        ("POST", f"{p}/clients/{c}/reconnect", None),
        ("PATCH", f"{p}/clients/{c}/name", {"name": "Télé"}),
        ("PATCH", f"{p}/clients/{c}/ratelimit", {"mode": 0, "customRateLimit": {
            "downEnable": True, "downLimit": 50, "downUnit": 2, "upEnable": False, "upLimit": 1, "upUnit": 2}}),
        ("PATCH", f"{p}/clients/{c}/ratelimit", {"mode": 0, "customRateLimit": {
            "downEnable": False, "downLimit": 1, "downUnit": 2, "upEnable": False, "upLimit": 1, "upUnit": 2}}),
        ("POST", f"{p}/devices/{d}/reboot", None),
        ("POST", f"{p}/devices/{d}/locate", {"locateEnable": False}),
        ("POST", f"{p}/devices/{d}/start-online-upgrade", None),
        ("PUT", f"{p}/led", {"enable": False}),
        ("PATCH", f"{p}/wireless-network/ssids/s2/enable", {"ssidEnable": False}),
        ("PUT", f"{p}/switches/{sw}/ports/5/name", {"name": "Caméra"}),
        ("PUT", f"{p}/switches/{sw}/ports/5/poe-mode", {"poeMode": 0}),
        ("POST", f"{p}/switches/{sw}/multi-ports/poe-recovery", {"ports": [5, 6]}),
        ("POST", f"{p}/cmd/rogueaps/scan", None),
        ("DELETE", f"{p}/reboot-schedules/r1", None),
    ]


def test_write_errors_and_generic_calls(controller):
    error, text = call(controller, "api_request", {"method": "POST", "path": "/sites/x/fail"}, allow_write=True)
    assert error and "Invalid request parameters" in text
    error, text = call(controller, "api_request", {"method": "GET", "path": "/sites"}, allow_write=True)
    assert error and "api_get" in text
    error, text = call(controller, "api_request", {"method": "POST", "path": "/../authorize/token"}, allow_write=True)
    assert error and "invalid path" in text
    error, text = call(controller, "set_switch_port", {"mac": "AA-AA-AA-AA-AA-02", "port": 1}, allow_write=True)
    assert error and "nothing to change" in text
    error, text = call(controller, "set_ssid_enabled", {"ssid": "nope", "enable": True}, allow_write=True)
    assert error and "no SSID" in text
    error, result = call(controller, "api_get", {"path": f"/sites/{SITE}/lan-profiles", "query": {"page": 1, "pageSize": 10}})
    assert not error and result["data"][0]["id"] == "p1"
    error, result = call(controller, "list_port_profiles", {})
    assert not error and result[0]["name"] == "All"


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
