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
# Newest first, like the controller: DHCP noise around a few rare events.
EVENTS = []
for i in range(320):
    EVENTS.append({"id": f"e{i}", "key": "EVENT_DHCP_ASSIGN", "module": "Device", "time": 1_797_164_000_000 - i * 60_000,
                   "content": f"DHCP Server allocated IP address 192.168.0.{i % 50} for the client[MAC: aa-bb-cc-dd-ee-{i % 99:02d}].\r"})
EVENTS.insert(40, {"id": "r1", "key": "EVENT_AP_DISCONNECTED", "module": "Device", "time": 1_797_161_590_000,
                   "content": "[AP:AP salon] was disconnected."})
EVENTS.insert(200, {"id": "r2", "key": "EVENT_SITE_CONFIG_CHANGED", "module": "System", "time": 1_797_152_000_000,
                    "content": "admin changed the WLAN settings."})
EVENTS.insert(300, {"id": "r3", "module": "Device", "time": 1_797_146_000_000,
                    "content": "WAN1 of [Gateway] link is down."})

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
                    f"{s}/logs/events": EVENTS,
                    f"{s}/logs/alerts": [{"msg": "alert", "time": 2}],
                    f"{s}/wireless-network/wlans/w1/ssids": [
                        {"ssidId": "s1", "name": "Maison", "security": 3, "pskSetting": {"securityKey": "supersecret"}},
                        {"ssidId": "s2", "name": "Invités", "security": 3}],
                    f"{s}/lan-profiles": [{"id": "p1", "name": "All"}],
                }
                # Like the controller: a missing required parameter is a
                # Spring error, without the errorCode of the Open API.
                required = {f"{s}/logs/events": ("filters.timeStart", "filters.timeEnd"),
                            f"{s}/logs/alerts": ("filters.timeStart", "filters.timeEnd"),
                            f"{s}/dashboard/wifi-summary": ("start", "end")}.get(path, ())
                if any(k not in query for k in required):
                    return self._send({"timestamp": 1, "status": 400, "error": "Bad Request", "path": url.path})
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
                    f"{s}/dashboard/wifi-summary": {"totalSsids": 2},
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
    _, events = call(controller, "list_events", {"hours": 2, "limit": 5})
    assert len(events["entries"]) == 5 and events["entries"][0]["type"] == "EVENT_DHCP_ASSIGN"
    assert "key" not in events["entries"][0] and events["entries"][0]["at"]
    query = next(q for p, q in controller.seen if p.endswith("/logs/events"))
    assert int(query["filters.timeEnd"]) - int(query["filters.timeStart"]) == 2 * 3600 * 1000  # milliseconds
    error, alerts = call(controller, "list_alerts", {"module": "Device", "resolved": False})
    assert not error and alerts["entries"][0]["msg"] == "alert"
    query = [q for p, q in controller.seen if p.endswith("/logs/alerts")][-1]
    assert query["filters.module"] == "Device" and query["filters.resolved"] == "false"
    _, found = call(controller, "list_events", {"search": "salon"})
    assert [e["id"] for e in found["entries"]] == ["r1"] and found["coverage"]["complete"] is True
    _, overview = call(controller, "get_site_overview")
    assert overview["overview"]["totalDeviceNum"] == 3 and overview["wifi"]["totalSsids"] == 2
    query = [q for p, q in controller.seen if p.endswith("/wifi-summary")][-1]
    assert int(query["end"]) - int(query["start"]) == 86400  # seconds


def test_events_without_the_noise(controller):
    error, result = call(controller, "list_events", {"hours": 168, "exclude": ["DHCP"], "limit": 50})
    assert not error and [e["id"] for e in result["entries"]] == ["r1", "r2", "r3"]
    coverage = result["coverage"]
    assert {k: coverage[k] for k in ("hours", "scanned", "complete", "excluded")} == \
        {"hours": 168, "scanned": 323, "complete": True, "excluded": 320}
    error, result = call(controller, "list_events", {"exclude": "dhcp", "max_scan": 100})
    assert not error and [e["id"] for e in result["entries"]] == ["r1"]
    assert result["coverage"]["complete"] is False and "max_scan" in result["coverage"]["note"]


def test_coverage_is_never_complete_when_a_limit_stops_the_reading(controller):
    # 50 lines asked over 7 days: the first 50 lines are read, older ones not.
    error, result = call(controller, "list_events", {"hours": 168, "limit": 50})
    coverage = result["coverage"]
    assert not error and len(result["entries"]) == 50
    assert coverage["complete"] is False and coverage["stopped"] == "limit" and "limit" in coverage["note"]
    assert coverage["oldest"] == result["entries"][-1]["at"] and coverage["scanned"] == 50
    assert coverage["from"] < coverage["to"] and "before reaching the start" in coverage["note"]


def test_empty_answers_and_counters(controller):
    error, result = call(controller, "list_events", {"hours": 168, "exclude": ["DHCP", "salon", "WLAN", "WAN"]})
    assert not error and result["entries"] == [] and result["coverage"]["excluded"] == 323
    assert result["coverage"]["complete"] is True
    error, result = call(controller, "list_events", {"hours": 168, "search": "nothing-like-this"})
    assert result["entries"] == [] and result["coverage"]["notMatched"] == 323
    # Lines read past the limit to check for more are not counted.
    error, result = call(controller, "list_events", {"hours": 168, "exclude": ["DHCP"], "limit": 1})
    assert [e["id"] for e in result["entries"]] == ["r1"] and result["coverage"]["stopped"] == "limit"
    assert result["coverage"]["scanned"] == 41 and result["coverage"]["excluded"] == 40
    # The limit reached exactly on the last matching line: everything was read.
    error, result = call(controller, "list_events", {"hours": 168, "exclude": ["DHCP"], "limit": 3})
    assert [e["id"] for e in result["entries"]] == ["r1", "r2", "r3"]
    assert result["coverage"]["complete"] is True and "stopped" not in result["coverage"]
    error, result = call(controller, "summarize_events", {"hours": 168, "max_scan": 100})
    assert result["coverage"]["complete"] is False and result["coverage"]["stopped"] == "max_scan"
    error, result = call(controller, "summarize_events", {"hours": 168})
    assert result["coverage"]["complete"] is True


def test_event_summary(controller):
    error, result = call(controller, "summarize_events", {"hours": 168})
    assert not error and result["total"] == 323
    kinds = result["kinds"]
    assert kinds[0]["kind"] == "EVENT_DHCP_ASSIGN" and kinds[0]["count"] == 320
    assert kinds[0]["first"] < kinds[0]["last"] and "DHCP Server" in kinds[0]["example"]
    # Without a type, a line is grouped by its text with addresses and numbers taken out.
    assert any(k["kind"] == "WAN# of [Gateway] link is down." for k in kinds)
    assert sorted(e["id"] for e in result["rare"]) == ["r1", "r2", "r3"]
    error, result = call(controller, "summarize_events", {"hours": 168, "rare_max": 0})
    assert not error and result["rare"] == []
    error, result = call(controller, "summarize_alerts", {})
    assert not error and result["total"] == 1


def test_http_errors_are_described(controller):
    client = om.OmadaClient(controller.url, "cid", "secret")
    with pytest.raises(om.OmadaError, match=r"HTTP 400 Bad Request"):
        client.get(f"/sites/{SITE}/logs/events")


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
    assert {t["name"] for t in om.WRITE_TOOLS} >= {"block_client", "reboot_device", "set_switch_port"}
    # No generic access: every tool calls fixed paths.
    assert not any(t["name"].startswith("api_") for t in om.TOOLS + om.WRITE_TOOLS)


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
    ]


def test_write_errors(controller):
    error, text = call(controller, "set_switch_port", {"mac": "AA-AA-AA-AA-AA-02", "port": 1}, allow_write=True)
    assert error and "nothing to change" in text
    error, text = call(controller, "set_ssid_enabled", {"ssid": "nope", "enable": True}, allow_write=True)
    assert error and "no SSID" in text
    error, result = call(controller, "list_port_profiles", {})
    assert not error and result[0]["name"] == "All"
    client = om.OmadaClient(controller.url, "cid", "secret", allow_write=True)
    with pytest.raises(om.OmadaError, match="invalid path"):
        client.request("POST", "/../authorize/token")
