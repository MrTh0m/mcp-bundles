"""Tests for gateway/servers/freebox_mcp.py against a fake Freebox OS.

The fake box implements discovery, the pairing (authorization accepted
"on the screen" by the test), the challenge/session login with HMAC-SHA1,
session expiry, rights, and the read endpoints the tools use.
"""

import hashlib
import hmac
import json
import os
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "bundles" / "freebox" / "server" / "freebox_mcp.py"
SHARED = ROOT / "shared"
sys.path.insert(0, str(SERVER.parent))
sys.path.insert(0, str(SHARED))

import freebox_mcp as fb  # noqa: E402

HOSTS = [
    {"primary_name": "nas", "active": True, "reachable": True, "vendor_name": "Synology",
     "l2ident": {"id": "00:11:32:00:00:01", "type": "mac_address"},
     "l3connectivities": [{"addr": "192.168.1.10", "af": "ipv4", "active": True}]},
    {"primary_name": "old-phone", "active": False, "l2ident": {"id": "AA:00:00:00:00:02"},
     "l3connectivities": []},
]


class FakeFreebox:
    def __init__(self, mode="router", rights=None):
        self.mode = mode
        self.rights = rights or {"settings": False, "calls": False}
        self.apps = {}  # track_id -> {"token", "status"}
        self.sessions = set()
        self.challenge = "chal-1"
        self.expire_next = False
        self.methods = []
        self.writes = []
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def accept_all(self):
        for app in self.apps.values():
            app["status"] = "granted"

    def close(self):
        self.httpd.shutdown()

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, payload, code=200):
                data = json.dumps(payload).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _ok(self, result):
                self._send({"success": True, "result": result})

            def _err(self, code, http=200, **extra):
                self._send({"success": False, "error_code": code, "msg": code, **extra}, http)

            def _body(self):
                length = int(self.headers.get("Content-Length") or 0)
                return json.loads(self.rfile.read(length)) if length else None

            def _authed(self):
                token = self.headers.get("X-Fbx-App-Auth", "")
                if fake.expire_next:
                    fake.expire_next = False
                    fake.sessions.discard(token)
                if token not in fake.sessions:
                    self._err("auth_required", 403)
                    return False
                return True

            def do_POST(self):
                fake.methods.append(("POST", self.path))
                path = urlparse(self.path).path
                body = self._body()
                if path == "/api/v15/login/authorize/":
                    track = len(fake.apps) + 1
                    fake.apps[track] = {"token": f"tok-{track}", "status": "pending"}
                    return self._ok({"app_token": f"tok-{track}", "track_id": track})
                if path == "/api/v15/login/session/":
                    for app in fake.apps.values():
                        good = hmac.new(app["token"].encode(), fake.challenge.encode(), hashlib.sha1).hexdigest()
                        if app["status"] == "granted" and body["password"] == good:
                            token = f"sess-{len(fake.sessions) + 1}-{time.time()}"
                            fake.sessions.add(token)
                            return self._ok({"session_token": token, "permissions": fake.rights})
                    return self._err("invalid_token", 403)
                if path in ("/api/v15/wifi/custom_key/", "/api/v15/fw/redir/", "/api/v15/dhcp/static_lease/",
                            "/api/v15/parental/filter/", "/api/v15/call/log/mark_all_as_read/", "/api/v15/system/reboot/"):
                    if not self._authed():
                        return
                    fake.writes.append(("POST", path[len("/api/v15"):], body))
                    if path.endswith("parental/filter/") and not fake.rights.get("parental"):
                        return self._err("insufficient_rights", 403, missing_right="parental")
                    return self._ok({"id": 7, **(body or {})})
                if path == "/api/v15/rrd/":
                    if not self._authed():
                        return
                    rows = [{"time": body["date_start"] + i * 60, "rate_down": i} for i in range(1000)]
                    return self._ok({"date_start": body["date_start"], "date_end": body["date_end"], "data": rows})
                self._err("invalid_request", 404)

            def _change(self, method):
                fake.methods.append((method, self.path))
                body = self._body()
                if not self._authed():
                    return
                fake.writes.append((method, urlparse(self.path).path[len("/api/v15"):], body))
                return self._ok(body or {})

            def do_PUT(self):
                self._change("PUT")

            def do_DELETE(self):
                self._change("DELETE")

            def do_GET(self):
                fake.methods.append(("GET", self.path))
                path = urlparse(self.path).path
                if path == "/api_version":
                    return self._send({"uid": "box-uid", "api_version": "15.0", "api_base_url": "/api/",
                                       "box_model": "fbxgw9-r1", "box_model_name": "Freebox v9 (r1)"})
                prefix = "/api/v15"
                if not path.startswith(prefix):
                    return self._err("invalid_request", 404)
                path = path[len(prefix):]
                if path.startswith("/login/authorize/"):
                    track = int(path.rstrip("/").rsplit("/", 1)[1])
                    app = fake.apps.get(track)
                    return self._ok({"status": app["status"] if app else "unknown", "challenge": fake.challenge})
                if path == "/login/":
                    return self._ok({"logged_in": False, "challenge": fake.challenge})
                if not self._authed():
                    return
                if path == "/call/log/" and not fake.rights.get("calls"):
                    return self._err("insufficient_rights", 403, missing_right="calls")
                routes = {
                    "/system/": {"firmware_version": "4.13.2", "uptime_val": 3600,
                                 "sensors": [{"id": "temp_cpu0", "value": 55}], "fans": [{"id": "fan0", "value": 1800}]},
                    "/lan/config/": {"type": fake.mode, "ip": "192.168.1.254"},
                    "/connection/": {"state": "up", "media": "ftth", "ipv4": "203.0.113.5", "rate_down": 1000},
                    "/connection/config/": {"ping": True, "remote_access": False},
                    "/connection/ftth/": {"sfp_present": True, "sfp_pwr_rx": -1800},
                    "/lan/browser/interfaces/": [{"name": "pub", "host_count": 2}, {"name": "wifiguest", "host_count": 0}],
                    "/lan/browser/pub/": HOSTS,
                    "/wifi/config/": {"enabled": True},
                    "/wifi/ap/": [{"id": 0, "name": "5G", "status": {"state": "active"}}],
                    "/wifi/ap/0/stations/": [{"mac": "x"}, {"mac": "y"}],
                    "/wifi/bss/": [{"id": "bss0", "config": {"ssid": "Maison", "encryption": "wpa2_psk_ccmp",
                                                             "key": "motdepassewifi"}}],
                    "/dhcp/config/": {"enabled": True},
                    "/dhcp/dynamic_lease/": [{"mac": "a", "ip": "192.168.1.20"}],
                    "/dhcp/static_lease/": [],
                    "/fw/redir/": [{"lan_port": 443, "wan_port_start": 443, "lan_ip": "192.168.1.41"}],
                    "/switch/status/": [{"id": 1, "link": "up", "speed": "10000"}],
                    "/call/log/": [{"number": "0102030405", "type": "missed"}] * 80,
                    "/wifi/custom_key/": [{"id": 1, "remaining": 3600, "params": {"key": "guestsecret", "description": "Paul"}}],
                }
                if path in routes:
                    return self._ok(routes[path])
                self._err("invalid_request", 404)

        return Handler


@pytest.fixture
def box():
    fake = FakeFreebox()
    yield fake
    fake.close()


@pytest.fixture
def store(tmp_path):
    return fb.TokenStore(str(tmp_path / "token.json"))


def call(tools, name, args=None):
    result = fb.Server(tools).call_tool(name, args or {})
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


def paired(box, store):
    tools = fb.Tools(fb.FreeboxClient(box.url, store))
    error, text = call(tools, "get_box_info")
    assert error and "screen of the Freebox" in text
    box.accept_all()
    return tools


def test_pairing_flow_and_token_kept(box, store):
    tools = fb.Tools(fb.FreeboxClient(box.url, store))
    error, text = call(tools, "get_box_info")
    assert error and "accept" in text and len(box.apps) == 1
    error, text = call(tools, "get_box_info")  # still pending: no second request
    assert error and "waiting" in text and len(box.apps) == 1
    box.accept_all()
    error, info = call(tools, "get_box_info")
    assert not error and info["model"] == "Freebox v9 (r1)" and info["system"]["firmware_version"] == "4.13.2"
    assert info["networkMode"] == "router" and "note" not in info
    saved = json.loads(Path(store.path).read_text())
    assert saved["box-uid"]["status"] == "granted"
    assert oct(os.stat(store.path).st_mode & 0o777) == "0o600"
    # A new process reuses the token: no new authorization.
    error, _ = call(fb.Tools(fb.FreeboxClient(box.url, store)), "get_connection")
    assert not error and len(box.apps) == 1


def test_denied_authorization_asks_again(box, store):
    tools = fb.Tools(fb.FreeboxClient(box.url, store))
    call(tools, "get_box_info")
    box.apps[1]["status"] = "denied"
    error, text = call(tools, "get_box_info")
    assert error and "refused on the Freebox" in text and len(box.apps) == 2


def test_revoked_token_is_forgotten(box, store):
    tools = paired(box, store)
    assert not call(tools, "get_box_info")[0]
    box.apps.clear()
    box.sessions.clear()
    tools2 = fb.Tools(fb.FreeboxClient(box.url, store))
    error, text = call(tools2, "get_box_info")
    assert error and "revoked" in text
    assert store.get("box-uid") == {}


def test_session_expiry_is_handled(box, store):
    tools = paired(box, store)
    assert not call(tools, "get_switch_status")[0]
    box.expire_next = True
    error, ports = call(tools, "get_switch_status")
    assert not error and ports[0]["link"] == "up"


def test_settings_right_is_flagged(store):
    fake = FakeFreebox(rights={"settings": True})
    try:
        tools = paired(fake, store)
        _, info = call(tools, "get_box_info")
        assert "settings" in info["note"] and info["applicationRights"]["settings"] is True
    finally:
        fake.close()


def test_connection_history_hosts(box, store):
    tools = paired(box, store)
    _, conn = call(tools, "get_connection")
    assert conn["status"]["media"] == "ftth" and conn["ftth"]["sfp_present"] is True and "xdsl" not in conn
    _, history = call(tools, "get_history", {"db": "net", "hours": 2, "points": 50})
    assert history["pointsAvailable"] == 1000 and len(history["data"]) == 50
    assert history["data"][-1]["rate_down"] == 999
    error, text = call(tools, "get_history", {"db": "nope"})
    assert error
    _, hosts = call(tools, "list_lan_hosts")
    assert hosts["count"] == 1 and hosts["hosts"][0] == {
        "name": "nas", "mac": "00:11:32:00:00:01", "ips": ["192.168.1.10"], "vendor": "Synology",
        "active": True, "reachable": True, "interface": "pub"}
    _, everyone = call(tools, "list_lan_hosts", {"active_only": False})
    assert everyone["count"] == 2
    _, found = call(tools, "list_lan_hosts", {"active_only": False, "search": "synology"})
    assert found["count"] == 1


def test_wifi_key_is_hidden(box, store):
    tools = paired(box, store)
    _, wifi = call(tools, "get_wifi")
    assert wifi["networks"][0]["config"]["ssid"] == "Maison"
    assert wifi["networks"][0]["config"]["key"] == "<hidden>"
    assert "motdepassewifi" not in json.dumps(wifi)
    assert wifi["stationsPerAccessPoint"] == {"5G": 2}


def test_bridge_mode_and_router_tools(store):
    fake = FakeFreebox(mode="bridge")
    try:
        tools = paired(fake, store)
        _, hosts = call(tools, "list_lan_hosts")
        assert "bridge mode" in hosts["note"]
        _, info = call(tools, "get_box_info")
        assert info["networkMode"] == "bridge"
        _, redirs = call(tools, "list_port_forwards")
        assert redirs["networkMode"] == "bridge" and redirs["rules"][0]["lan_port"] == 443
        _, dhcp = call(tools, "list_dhcp_leases")
        assert dhcp["dynamic"][0]["ip"] == "192.168.1.20"
    finally:
        fake.close()


def test_calls_need_the_right(box, store):
    tools = paired(box, store)
    error, text = call(tools, "list_calls")
    assert error and "'calls' right" in text
    box.rights["calls"] = True
    box.sessions.clear()
    tools = fb.Tools(fb.FreeboxClient(box.url, store))
    error, calls = call(tools, "list_calls", {"limit": 10})
    assert not error and len(calls) == 10


def test_only_read_requests(box, store):
    tools = paired(box, store)
    for tool in fb.TOOLS:
        call(tools, tool["name"])
    posts = {p for m, p in box.methods if m == "POST"}
    assert posts <= {"/api/v15/login/authorize/", "/api/v15/login/session/", "/api/v15/rrd/"}
    client = fb.FreeboxClient(box.url, store)
    with pytest.raises(fb.FreeboxError, match="read-only"):
        client.call("PUT", "/lan/config/", {"type": "bridge"})
    with pytest.raises(fb.FreeboxError, match="read-only"):
        client.call("POST", "/system/reboot/")
    for tool in fb.TOOLS:
        assert tool["annotations"]["readOnlyHint"] is True and hasattr(fb.Tools, "tool_" + tool["name"])


def test_one_authorization_for_two_processes(box, store):
    """The Test button and the gateway may start at the same time."""
    clients = [fb.FreeboxClient(box.url, store) for _ in range(4)]
    threads = [threading.Thread(target=fb.start_pairing, args=(c,)) for c in clients]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(box.apps) == 1


def test_not_a_freebox():
    client = fb.FreeboxClient("http://127.0.0.1:9", fb.TokenStore("/tmp/none.json"), timeout=2)
    error, text = call(fb.Tools(client), "get_box_info")
    assert error and "cannot reach the Freebox" in text


def test_stdio_end_to_end(box, tmp_path):
    env = dict(os.environ, PYTHONPATH=str(SHARED), FREEBOX_URL=box.url, FREEBOX_TOKEN_FILE=str(tmp_path / "t.json"))
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    proc = subprocess.Popen([sys.executable, str(SERVER)], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, text=True, env=env)
    proc.stdin.write("\n".join(json.dumps(r) for r in requests) + "\n")
    proc.stdin.flush()
    replies = [json.loads(proc.stdout.readline()) for _ in requests]
    assert replies[0]["result"]["serverInfo"]["name"] == "freebox"
    assert len(replies[1]["result"]["tools"]) == len(fb.TOOLS)
    # The startup thread asked for the authorization on its own.
    deadline = time.time() + 10
    while not box.apps and time.time() < deadline:
        time.sleep(0.1)
    assert len(box.apps) == 1
    box.accept_all()
    proc.stdin.write(json.dumps({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                                 "params": {"name": "get_connection", "arguments": {}}}) + "\n")
    proc.stdin.flush()
    reply = json.loads(proc.stdout.readline())
    assert json.loads(reply["result"]["content"][0]["text"])["status"]["state"] == "up"
    proc.stdin.close()
    proc.wait(timeout=10)
    assert "tok-" not in proc.stderr.read()


def test_watcher_follows_the_pairing(box, store, capsys):
    """The watcher asks once, logs what to do, sees the approval, and asks
    again when the page forgets the token ("Pair again")."""
    client = fb.FreeboxClient(box.url, store)
    stop = threading.Event()
    thread = threading.Thread(target=fb.watch_pairing, args=(client, 0.05, stop), daemon=True)
    thread.start()

    def wait_for(check):
        deadline = time.time() + 10
        while not check() and time.time() < deadline:
            time.sleep(0.05)
        assert check()

    wait_for(lambda: store.get("box-uid").get("status") == "pending")
    box.accept_all()
    wait_for(lambda: store.get("box-uid").get("status") == "granted")
    entry = store.get("box-uid")
    assert entry["model"] == "Freebox v9 (r1)" and entry["granted"] >= entry["requested"]
    with store.locked():
        store.put("box-uid", None)
    wait_for(lambda: len(box.apps) == 2)
    stop.set()
    thread.join(5)
    err = capsys.readouterr().err
    assert "ACTION REQUIRED" in err and "paired with Freebox v9 (r1)" in err
    assert err.count("ACTION REQUIRED") == 2 and "tok-" not in err


def write_tools(box, store, **rights):
    box.rights.update(rights)
    tools = fb.Tools(fb.FreeboxClient(box.url, store, allow_write=True))
    error, text = call(tools, "get_box_info")
    box.accept_all()
    return tools


def test_write_tools_are_off_by_default(box, store):
    tools = paired(box, store)
    listed = fb.Server(tools).handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]
    assert {t["name"] for t in listed} == {t["name"] for t in fb.TOOLS}
    error, text = call(tools, "reboot_freebox", {"confirm": "Freebox"})
    assert error and "unknown tool" in text
    with pytest.raises(fb.FreeboxError, match="read-only"):
        tools.client.call("POST", "/system/reboot/")
    assert box.writes == []


def test_write_tools_when_allowed(box, store):
    tools = write_tools(box, store, parental=True, calls=True)
    server = fb.Server(tools)
    listed = {t["name"]: t for t in server.handle({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})["result"]["tools"]}
    assert set(listed) == {t["name"] for t in fb.TOOLS + fb.WRITE_TOOLS}
    assert listed["reboot_freebox"]["annotations"]["destructiveHint"] is True
    assert all(listed[t["name"]]["annotations"]["readOnlyHint"] is False for t in fb.WRITE_TOOLS)
    assert "get the user's agreement" in server.instructions

    def ok(name, args):
        error, value = call(tools, name, args)
        assert not error, value
        return value

    assert call(tools, "set_wifi_enabled", {"enabled": False})[0]  # needs confirm
    ok("set_wifi_enabled", {"enabled": False, "confirm": "wifi"})
    ok("set_wifi_network_enabled", {"network_id": "00:24:D4:AA:BB:CC", "enabled": True})
    guest = ok("create_guest_wifi_access", {"description": "Paul", "hours": 48})
    assert len(guest["accessCode"]) == 12 and guest["hours"] == 48 and guest["internetOnly"] is True
    unlimited = ok("create_guest_wifi_access", {"description": "Famille", "hours": 0, "code": "bienvenue123",
                                                "internet_only": False})
    assert unlimited["accessCode"] == "bienvenue123" and unlimited["hours"] == 0
    ok("delete_guest_wifi_access", {"id": 1})
    ok("add_port_forward", {"lan_ip": "192.168.1.41", "lan_port": 443, "wan_port": 8443})
    ok("set_port_forward_enabled", {"id": 3, "enabled": False, "confirm": "3"})
    assert call(tools, "delete_port_forward", {"id": 3, "confirm": "4"})[0]
    ok("delete_port_forward", {"id": 3, "confirm": 3})
    ok("add_dhcp_static_lease", {"mac": "00:11:22:33:44:55", "ip": "192.168.1.50"})
    ok("delete_dhcp_static_lease", {"id": "00:11:22:33:44:55"})
    assert call(tools, "block_devices", {"macs": ["00:11:22:33:44:55"], "confirm": "00:11:22:33:44:66"})[0]
    ok("block_devices", {"macs": ["00:11:22:33:44:55"], "description": "console", "confirm": "00-11-22-33-44-55"})
    ok("set_parental_filter_mode", {"id": 7, "mode": "schedule"})
    ok("set_parental_filter_mode", {"id": 7, "mode": "webonly"})
    ok("delete_parental_filter", {"id": 7})
    ok("mark_calls_read", {})
    ok("mark_calls_read", {"id": 12})
    ok("delete_call", {"id": 12})
    assert call(tools, "reboot_freebox", {"confirm": True})[0]  # needs confirm "Freebox"
    ok("reboot_freebox", {"confirm": "freebox"})
    writes = [(m, p) for m, p, _ in box.writes]
    assert writes == [
        ("PUT", "/wifi/config/"), ("PUT", "/wifi/bss/00:24:D4:AA:BB:CC"),
        ("POST", "/wifi/custom_key/"), ("POST", "/wifi/custom_key/"), ("DELETE", "/wifi/custom_key/1"),
        ("POST", "/fw/redir/"), ("PUT", "/fw/redir/3"), ("DELETE", "/fw/redir/3"),
        ("POST", "/dhcp/static_lease/"), ("DELETE", "/dhcp/static_lease/00:11:22:33:44:55"),
        ("POST", "/parental/filter/"), ("PUT", "/parental/filter/7"), ("PUT", "/parental/filter/7"),
        ("DELETE", "/parental/filter/7"),
        ("POST", "/call/log/mark_all_as_read/"), ("PUT", "/call/log/12"), ("DELETE", "/call/log/12"),
        ("POST", "/system/reboot/"),
    ]
    bodies = {i: b for i, (_, _, b) in enumerate(box.writes)}
    assert bodies[0] == {"enabled": False}
    assert bodies[2]["params"]["duration"] == 48 * 3600 and bodies[2]["params"]["accessType"] == "net_only"
    assert bodies[3]["params"]["duration"] == 0 and bodies[3]["params"]["accessType"] == "full"
    assert bodies[5] == {"enabled": True, "ip_proto": "tcp", "lan_ip": "192.168.1.41", "lan_port": 443,
                         "wan_port_start": 8443, "wan_port_end": 8443, "comment": "", "src_ip": "0.0.0.0"}
    assert bodies[10] == {"macs": ["00:11:22:33:44:55"], "desc": "console", "forced": True, "forced_mode": "denied"}
    assert bodies[11] == {"forced": False} and bodies[12] == {"forced": True, "forced_mode": "webonly"}
    assert bodies[15] == {"new": False}


def test_guest_codes_hidden_when_listed(box, store):
    tools = paired(box, store)
    _, keys = call(tools, "list_guest_wifi_access")
    assert keys[0]["params"]["key"] == "<hidden>" and "guestsecret" not in json.dumps(keys)


def test_only_listed_writes_even_when_allowed(box, store):
    tools = write_tools(box, store)
    for method, path in [("PUT", "/lan/config/"), ("POST", "/system/shutdown/"), ("DELETE", "/wifi/bss/x"),
                         ("PUT", "/wifi/bss/a/b"), ("POST", "/fw/redir/1"), ("DELETE", "/fw/redir/abc")]:
        with pytest.raises(fb.FreeboxError, match="not a write"):
            tools.client.call(method, path, {})
    error, text = call(tools, "block_devices", {"macs": ["aa"], "confirm": "aa"})
    assert error and "'parental' right" in text
    assert call(tools, "set_parental_filter_mode", {"id": 1, "mode": "off"})[0]


def test_application_name_follows_the_mode(box, store):
    write_tools(box, store)
    assert fb.FreeboxClient(box.url, store, allow_write=True).app_name == "MCP Gateway"
    assert fb.FreeboxClient(box.url, store).app_name == "MCP Gateway (lecture seule)"


def test_names_from_lists_and_window(box, store, monkeypatch):
    tools = write_tools(box, store)
    tools.window = fb.guards.Window("01:00-06:00")
    # The network is known by its SSID too.
    assert "Maison" in tools._names("/wifi/bss/", "bss0", "config.ssid")
    error, text = call(tools, "set_wifi_network_enabled", {"network_id": "bss0", "enabled": False, "confirm": "Autre"})
    assert error and "'confirm'" in text
    assert not call(tools, "set_wifi_network_enabled", {"network_id": "bss0", "enabled": False, "confirm": "maison"})[0]
    monkeypatch.setattr(fb.guards.Window, "now_minutes", lambda self: 15 * 60)
    error, text = call(tools, "reboot_freebox", {"confirm": "Freebox"})
    assert error and "maintenance window" in text
    assert ("POST", "/system/reboot/") not in [(m, p) for m, p, _ in box.writes]
