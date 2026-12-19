"""Tests for the Omada server against a fake Omada controller.

The fake controller speaks the subset of the Open API the server uses:
/api/info, the client credentials token, sites, devices, clients, WAN,
WLANs, events and alerts, with pagination and token expiry; it records the
changes (POST, PUT, PATCH, DELETE) it receives.
"""

import copy
import io
import json
import os
import time
import zipfile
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
    {"mac": "AA-AA-AA-AA-AA-03", "name": "AP salon", "type": "ap", "status": 1, "ip": "",
     "model": "EAP115-Wall(EU) v1.0", "firmwareVersion": "5.0.4 Build 20220216 Rel. 57495"},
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
        # Firmware: current and latest version per device, result of the last upgrade.
        self.firmware = {"AA-AA-AA-AA-AA-01": ("1.0", "1.1"), "AA-AA-AA-AA-AA-02": ("2.0", "2.1"),
                         "AA-AA-AA-AA-AA-03": ("3.0", "3.1")}
        self.upgrade = {"finished": True, "success": True}
        self.devices = copy.deepcopy(DEVICES)
        self.backups = []  # backup files kept on the controller
        self.manual = {"finished": False, "unfinishedCount": 1}
        self.uploads = []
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
                raw = self.rfile.read(length) if length else b""
                if self.headers.get("Content-Type", "").startswith("multipart/form-data"):
                    fake.uploads.append(raw)
                    body = {"multipart": len(raw)}
                else:
                    body = json.loads(raw) if raw else None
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
                if path.endswith("/start-check-latest-firmware"):
                    return self._send({"errorCode": 0, "result": {"taskId": "t1"}})
                if path.endswith("/start-online-upgrade"):
                    fake.upgrade = {"finished": False, "success": False}
                if path == "/maintenance/backup/self-server":
                    fake.backups.append({"fileName": f"backup{len(fake.backups)}.cfg", "size": 1000,
                                         "backupTime": int(time.time() * 1000)})
                if path.endswith("/devices/upgrade-file"):
                    return self._send({"errorCode": 0, "result": {"fileId": "f1"}})
                if path.endswith("/start-manually-upgrade"):
                    return self._send({"errorCode": 0, "result": {"taskId": "m1"}})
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
                    f"{s}/devices": fake.devices,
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
                for mac, (cur, last) in fake.firmware.items():
                    single[f"{s}/devices/{mac}/latest-firmware-info"] = {
                        "curFwVer": cur, "lastFwVer": last, "fwReleaseLog": f"Fixes for {last}"}
                    if fake.upgrade is not None:  # None: the controller forgot the upgrade
                        single[f"{s}/devices/{mac}/online-upgrade-result"] = fake.upgrade
                single["/maintenance/backup/result"] = {"status": 0}
                single["/maintenance/backup/files"] = {"fileList": fake.backups}
                if fake.manual is not None:  # None: the controller dropped the task
                    single[f"{s}/multi-devices/manually-upgrade-tasks/m1"] = fake.manual
                single[f"{s}/all-devices/check-latest-firmware-tasks/t1"] = {
                    "finished": True, "apMacList": ["AA-AA-AA-AA-AA-03"], "switchMacList": [], "gatewayMacList": []}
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
        # plan_manual_upgrade changes nothing, but only makes sense with download_firmware.
        assert tool["annotations"]["readOnlyHint"] is (tool["name"] == "plan_manual_upgrade")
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
    ok("reboot_device", {"mac": d, "confirm": "AP salon"})
    ok("locate_device", {"mac": d, "enable": False})
    ok("upgrade_device_firmware", {"mac": d, "confirm": "ap salon"})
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


# ------------------------------------------------------------------ firmware

def test_firmware_reads_work_read_only(controller):
    error, status = call(controller, "firmware_status")
    assert not error, status
    assert status["waiting"] == ["Gateway", "Switch", "AP salon"]
    gw = status["devices"][0]
    assert (gw["current"], gw["latest"], gw["upgrade"], gw["notes"]) == ("1.0", "1.1", True, "Fixes for 1.1")
    error, check = call(controller, "check_firmware_updates")
    assert not error, check
    assert check["withUpdate"] == ["AP salon"]
    # The check is the only POST, and changes no device.
    assert controller.writes == [("POST", f"/sites/{SITE}/all-devices/start-check-latest-firmware", None)]
    error, plan = call(controller, "plan_upgrades")
    assert not error and [s["name"] for s in plan["steps"]] == ["AP salon", "Switch", "Gateway"]
    assert plan["steps"][-1]["kind"] == "gateway" and "internet" in plan["steps"][-1]["effect"]
    assert "apply_upgrade_plan" not in {t["name"] for t in om.available_tools(tools_for(controller).client)}


def test_upgrade_plan_one_step_at_a_time(controller):
    tools = tools_for(controller, allow_write=True)
    server = om.Server(tools)

    def run(name, args=None):
        result = server.call_tool(name, args or {})
        text = result["content"][0]["text"]
        return result["isError"], (text if result["isError"] else json.loads(text))

    _, plan = run("plan_upgrades", {"devices": ["ap salon", "Gateway"]})
    pid = plan["plan_id"]
    assert [s["name"] for s in plan["steps"]] == ["AP salon", "Gateway"]
    error, text = run("apply_upgrade_plan", {"plan_id": pid, "confirm": "Gateway"})
    assert error and "'AP salon'" in text
    error, step = run("apply_upgrade_plan", {"plan_id": pid, "confirm": "AP salon"})
    assert not error and step["step"] == 1 and step["remaining"] == ["Gateway"]
    # Still running: the next step waits.
    error, text = run("apply_upgrade_plan", {"plan_id": pid, "confirm": "Gateway"})
    assert error and "not finished" in text
    # Another upgrade is refused too.
    error, text = run("upgrade_device_firmware", {"mac": "AA-AA-AA-AA-AA-02", "confirm": "Switch"})
    assert error and "one upgrade at a time" in text
    _, status = run("firmware_status")
    assert status["lastUpgrade"]["state"] == "running" and status["plans"][0]["steps"][0]["state"] == "started"
    controller.upgrade = {"finished": True, "success": True}
    controller.firmware["AA-AA-AA-AA-AA-03"] = ("3.1", "3.1")
    error, step = run("apply_upgrade_plan", {"plan_id": pid, "confirm": "gateway"})
    assert not error and step["step"] == 2 and step["remaining"] == "none, last step"
    upgrades = [w[1] for w in controller.writes if w[1].endswith("start-online-upgrade")]
    assert upgrades == [f"/sites/{SITE}/devices/AA-AA-AA-AA-AA-03/start-online-upgrade",
                        f"/sites/{SITE}/devices/AA-AA-AA-AA-AA-01/start-online-upgrade"]


def test_failed_step_stops_the_plan(controller):
    tools = tools_for(controller, allow_write=True)
    server = om.Server(tools)
    plan = json.loads(server.call_tool("plan_upgrades", {})["content"][0]["text"])
    pid = plan["plan_id"]
    assert not server.call_tool("apply_upgrade_plan", {"plan_id": pid, "confirm": "AP salon"})["isError"]
    controller.upgrade = {"finished": True, "success": False}
    result = server.call_tool("apply_upgrade_plan", {"plan_id": pid, "confirm": "Switch"})
    assert result["isError"] and "failed" in result["content"][0]["text"]
    result = server.call_tool("apply_upgrade_plan", {"plan_id": pid, "confirm": "Switch"})
    assert result["isError"] and "stopped" in result["content"][0]["text"]


def test_gateway_last_and_confirm(controller):
    error, text = call(controller, "upgrade_device_firmware",
                       {"mac": "AA-AA-AA-AA-AA-01", "confirm": "Gateway"}, allow_write=True)
    assert error and "gateway last" in text and "Switch" in text
    error, text = call(controller, "reboot_device", {"mac": "AA-AA-AA-AA-AA-01", "confirm": "Switch"}, allow_write=True)
    assert error and "'Gateway'" in text
    assert controller.writes == []


def test_maintenance_window(controller, monkeypatch):
    window = om.Window("01:00-06:00")
    tools = om.Tools(tools_for(controller, allow_write=True).client, "", window)
    server = om.Server(tools)
    monkeypatch.setattr(om.Window, "now_minutes", lambda self: 14 * 60)
    result = server.call_tool("reboot_device", {"mac": "AA-AA-AA-AA-AA-03", "confirm": "AP salon"})
    assert result["isError"] and "maintenance window" in result["content"][0]["text"]
    monkeypatch.setattr(om.Window, "now_minutes", lambda self: 2 * 60)
    assert not server.call_tool("reboot_device", {"mac": "AA-AA-AA-AA-AA-03", "confirm": "AP salon"})["isError"]
    night = om.Window("23:00-02:00")
    monkeypatch.setattr(om.Window, "now_minutes", lambda self: 30)
    night.check("x")
    monkeypatch.setattr(om.Window, "now_minutes", lambda self: 12 * 60)
    with pytest.raises(om.mcp_stdio.ToolError):
        night.check("x")
    with pytest.raises(om.mcp_stdio.ToolError):
        om.Window("tonight")


# ------------------------------------------------------------ manual firmware

def firmware_zip(*names):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name in names:
            archive.writestr(name, b"firmware " + name.encode())
    return buffer.getvalue()


class FakeDownload:
    def __init__(self, data, url):
        self.data, self.url = data, url

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, limit=-1):
        return self.data

    def geturl(self):
        return self.url


def manual_server(controller, files=None, final_url=None):
    tools = tools_for(controller, allow_write=True)
    asked = []

    def fetch(request, timeout=None):
        asked.append(request.full_url)
        return FakeDownload(files or firmware_zip("EAP115-Wall(EU)_V1_5.1.2 Build 20250709.bin", "Release Note.pdf"),
                            final_url or request.full_url)

    tools.fetch = fetch
    server = om.Server(tools)

    def run(name, args=None):
        result = server.call_tool(name, args or {})
        text = result["content"][0]["text"]
        return result["isError"], (text if result["isError"] else json.loads(text))

    return run, asked


URL = "https://static.tp-link.com/upload/firmware/2025/EAP115-Wall(EU)_V1_5.1.2 Build 20250709.zip"
PLAN = {"device": "AP salon", "version": "5.1.2 Build 20250709", "min_version": "none", "controller_version": "5.7",
        "irreversible": True}


def test_manual_tools_only_with_changes(controller):
    names = {t["name"] for t in om.available_tools(tools_for(controller).client)}
    assert "list_controller_backups" in names
    assert not names & {"backup_controller", "download_firmware", "plan_manual_upgrade", "apply_manual_upgrade"}


def test_download_only_from_tp_link(controller):
    run, asked = manual_server(controller)
    for url in ("http://static.tp-link.com/a.zip", "https://evil.example/tp-link.com/a.zip",
                "https://static.tp-link.com.evil.example/a.zip"):
        error, text = run("download_firmware", {"url": url})
        assert error and text.startswith("refused:"), url
    assert asked == []
    run, _ = manual_server(controller, final_url="https://evil.example/a.zip")
    error, text = run("download_firmware", {"url": URL})
    assert error and "outside the TP-Link sites" in text


def test_download_takes_the_bin_of_the_zip(controller):
    run, asked = manual_server(controller)
    error, fw = run("download_firmware", {"url": URL})
    assert not error, fw
    assert fw["file"] == "EAP115-Wall(EU)_V1_5.1.2 Build 20250709.bin" and fw["versionInName"] == "5.1.2 Build 20250709"
    assert "%20" in asked[0]  # spaces of TP-Link links are encoded
    run, _ = manual_server(controller, files=firmware_zip("a_5.1.2.bin", "b_5.1.3.bin"))
    error, text = run("download_firmware", {"url": URL})
    assert error and "choose one with 'file'" in text


def test_manual_plan_checks(controller):
    run, _ = manual_server(controller)
    _, fw = run("download_firmware", {"url": URL})
    base = {**PLAN, "firmware_id": fw["firmware_id"]}
    # Another model.
    error, text = run("plan_manual_upgrade", {**base, "device": "Switch"})
    assert error and "not for" in text
    # Version of the name differs.
    error, text = run("plan_manual_upgrade", {**base, "version": "5.1.37 Build 20261111"})
    assert error and "file name says 5.1.2" in text
    # Below the minimum version: intermediate version first.
    error, text = run("plan_manual_upgrade", {**base, "min_version": "5.1.1 Build 20250101"})
    assert error and "below the minimum" in text and "first" in text
    # Controller too old.
    error, text = run("plan_manual_upgrade", {**base, "controller_version": "6.2"})
    assert error and "upgrade the controller first" in text
    # No downgrade.
    controller.devices[2]["firmwareVersion"] = "5.1.2 Build 20250709 Rel. 66838"
    error, text = run("plan_manual_upgrade", base)
    assert error and "no downgrade" in text
    controller.devices[2]["firmwareVersion"] = "5.0.4 Build 20220216 Rel. 57495"
    error, plan = run("plan_manual_upgrade", base)
    assert not error, plan
    step = plan["steps"][0]
    assert (step["name"], step["confirm"], step["to"]) == ("AP salon", "AP salon", "5.1.2 Build 20250709")
    assert "cannot be undone" in step["effect"] and "backup_controller" in plan["backup"]
    assert controller.writes == []  # planning changes nothing


def test_hardware_version_must_match(controller):
    run, _ = manual_server(controller, files=firmware_zip("EAP115-Wall(EU)_V1.6_5.1.2 Build 20250709.bin"))
    _, fw = run("download_firmware", {"url": URL.replace("_V1_", "_V1.6_")})
    error, text = run("plan_manual_upgrade", {**PLAN, "firmware_id": fw["firmware_id"]})
    assert error and "hardware V1.6" in text


def test_manual_upgrade_needs_backup_then_runs_once(controller):
    run, _ = manual_server(controller)
    _, fw = run("download_firmware", {"url": URL})
    _, plan = run("plan_manual_upgrade", {**PLAN, "firmware_id": fw["firmware_id"]})
    pid = plan["plan_id"]
    error, text = run("apply_manual_upgrade", {"plan_id": pid, "confirm": "Switch"})
    assert error and "'AP salon'" in text
    error, text = run("apply_manual_upgrade", {"plan_id": pid, "confirm": "AP salon"})
    assert error and "backup_controller first" in text
    assert controller.writes == []
    error, backup = run("backup_controller")
    assert not error and backup["file"]["fileName"] == "backup0.cfg"
    error, text = run("apply_upgrade_plan", {"plan_id": pid, "confirm": "AP salon"})
    assert error and "apply_manual_upgrade" in text
    error, started = run("apply_manual_upgrade", {"plan_id": pid, "confirm": "ap salon"})
    assert not error, started
    paths = [w[1] for w in controller.writes]
    assert paths == ["/maintenance/backup/self-server", f"/sites/{SITE}/devices/upgrade-file",
                     f"/sites/{SITE}/multi-devices/start-manually-upgrade"]
    assert b"firmware EAP115-Wall(EU)_V1_5.1.2" in controller.uploads[0]
    assert controller.writes[-1][2] == {"fileId": "f1", "macs": ["AA-AA-AA-AA-AA-03"]}
    # Applied once; nothing else while it runs.
    error, text = run("apply_manual_upgrade", {"plan_id": pid, "confirm": "AP salon"})
    assert error and "already applied" in text
    error, text = run("upgrade_device_firmware", {"mac": "AA-AA-AA-AA-AA-02", "confirm": "Switch"})
    assert error and "one upgrade at a time" in text
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "running"
    # Task over, device back with the new version: done.
    controller.manual = {"finished": True, "unfinishedCount": 0}
    controller.devices[2]["firmwareVersion"] = "5.1.2 Build 20250709 Rel. 66838"
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "done" and status["lastUpgrade"]["to"] == "5.1.2 Build 20250709"


def test_manual_upgrade_wrong_version_fails(controller, monkeypatch):
    run, _ = manual_server(controller)
    _, fw = run("download_firmware", {"url": URL})
    _, plan = run("plan_manual_upgrade", {**PLAN, "firmware_id": fw["firmware_id"]})
    run("backup_controller")
    run("apply_manual_upgrade", {"plan_id": plan["plan_id"], "confirm": "AP salon"})
    controller.manual = {"finished": True, "unfinishedCount": 0}
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "restarting"
    monkeypatch.setattr(om, "MANUAL_SETTLE_MINUTES", 0)
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "failed" and "new version" in status["lastUpgrade"]["error"]


def test_version_helpers():
    assert om.parse_version("5.0.4 Build 20220216 Rel. 57495") == (5, 0, 4, 20220216)
    assert om.parse_version("EAP115-Wall(EU)_V1_5.1.37 Build 20261111.bin") == (5, 1, 37, 20261111)
    assert om.older((5, 0, 4, 20220216), (5, 1, 2)) and not om.older((5, 1, 2, 1), (5, 1, 2))
    assert om.model_key("EAP115-Wall(EU) v1.0") == "eap115wall" and om.hardware_of("ER605 v2.30") == "2.30"
    assert om.file_hardware("ER605(UN)_V2.30_2.4.4.zip") == {"2.30"}
    assert om.file_hardware("TL-SG2210MP(UN)_V1_1.0.13 Build 20250117.bin") == {"1"}


def test_manual_upgrade_done_when_the_controller_drops_the_task(controller, monkeypatch):
    run, _ = manual_server(controller)
    _, fw = run("download_firmware", {"url": URL})
    _, plan = run("plan_manual_upgrade", {**PLAN, "firmware_id": fw["firmware_id"]})
    run("backup_controller")
    run("apply_manual_upgrade", {"plan_id": plan["plan_id"], "confirm": "AP salon"})
    # The controller forgets the finished task: reading it is an error.
    controller.manual = None
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "unknown"
    controller.devices[2]["firmwareVersion"] = "5.1.2 Build 20250709 Rel. 66838"
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "done" and status["plans"][0]["steps"][0]["state"] == "done"
    # Not blocking the next upgrade any more, even once the device changes again.
    controller.devices[2]["firmwareVersion"] = "5.1.37 Build 20261111 Rel. 30177"
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "done"
    error, text = run("upgrade_device_firmware", {"mac": "AA-AA-AA-AA-AA-02", "confirm": "Switch"})
    assert "one upgrade at a time" not in text


def test_manual_upgrade_task_gone_and_old_version_fails(controller, monkeypatch):
    run, _ = manual_server(controller)
    _, fw = run("download_firmware", {"url": URL})
    _, plan = run("plan_manual_upgrade", {**PLAN, "firmware_id": fw["firmware_id"]})
    run("backup_controller")
    run("apply_manual_upgrade", {"plan_id": plan["plan_id"], "confirm": "AP salon"})
    controller.manual = None
    monkeypatch.setattr(om, "MANUAL_SETTLE_MINUTES", 0)
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "failed" and "new version" in status["lastUpgrade"]["error"]


def _runner(controller):
    server = om.Server(tools_for(controller, allow_write=True))

    def run(name, args=None):
        result = server.call_tool(name, args or {})
        text = result["content"][0]["text"]
        return result["isError"], (text if result["isError"] else json.loads(text))
    return run


def test_last_step_of_a_plan_is_marked_done(controller):
    run = _runner(controller)
    _, plan = run("plan_upgrades", {"devices": ["AP salon"]})
    run("apply_upgrade_plan", {"plan_id": plan["plan_id"], "confirm": "AP salon"})
    controller.upgrade = {"finished": True, "success": True}
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "done"
    assert status["plans"][0]["steps"][0]["state"] == "done"
    # The controller forgets it later: still done, nothing blocked.
    controller.upgrade = None
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "done"
    error, text = run("upgrade_device_firmware", {"mac": "AA-AA-AA-AA-AA-02", "confirm": "Switch"})
    assert not error, text


def test_forgotten_online_upgrade_is_done_when_the_version_changed(controller):
    run = _runner(controller)
    run("upgrade_device_firmware", {"mac": "AA-AA-AA-AA-AA-03", "confirm": "AP salon"})
    controller.upgrade = None
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "unknown"  # same version: cannot tell
    controller.devices[2]["firmwareVersion"] = "5.1.38 Build 20261201 Rel. 1"
    _, status = run("firmware_status", {"notes": False})
    assert status["lastUpgrade"]["state"] == "done"
