"""Tests for the Synology bundle against a fake DSM Web API."""

import json
import os
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs

import pytest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "bundles" / "synology" / "server" / "synology_mcp.py"
sys.path.insert(0, str(SERVER.parent))
sys.path.insert(0, str(ROOT / "shared"))

import synology_mcp as sm  # noqa: E402

CONNECTIONS = [
    {"time": "2026/12/13 10:01:02", "who": "admin", "descr": "User [admin] from [203.0.113.9] failed to log in via [DSM] due to authorization failure."},
    {"time": "2026/12/13 10:01:05", "who": "SYSTEM", "descr": "Host [203.0.113.9] was blocked via [DSM]."},
    {"time": "2026/12/13 09:00:00", "who": "thomas", "descr": "User [thomas] from [192.168.1.20] signed in to [DSM] successfully."},
]


class FakeDsm:
    def __init__(self, modern=True):
        self.modern = modern  # DSM 7 log type names, else older names
        self.sessions = set()
        self.calls = []
        self.drop_next = False
        self.blocked = [{"ip": "198.51.100.7", "recordtime": 1765600000, "expiretime": 0}]
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler())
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
                form = {k: v[0] for k, v in parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode()).items()}
                if self.path == "/webapi/auth.cgi":
                    if form.get("account") == "admin" and form.get("passwd") == "pw":
                        sid = f"sid{len(fake.sessions)}"
                        fake.sessions.add(sid)
                        return self._send({"success": True, "data": {"sid": sid, "synotoken": "tok"}})
                    return self._send({"success": False, "error": {"code": 400}})
                if form.get("_sid") not in fake.sessions:
                    return self._send({"success": False, "error": {"code": 119}})
                if fake.drop_next:
                    fake.drop_next = False
                    fake.sessions.discard(form["_sid"])
                    return self._send({"success": False, "error": {"code": 106}})
                params = {k: json.loads(v) for k, v in form.items() if k not in ("api", "method", "version", "_sid")}
                fake.calls.append((form["api"], form["method"], params, self.headers.get("X-SYNO-TOKEN")))
                api, method = form["api"], form["method"]
                if api == "SYNO.Core.SyslogClient.Log":
                    known = {"connection", "ftp,filestation,webdav,cifs,tftp,afp,rsync", "cifs"} if fake.modern \
                        else {"connlog", "ftpxfer,dsmfmxfer,webdavxfer,smbxfer,tftpxfer,afpxfer", "smbxfer"}
                    if params.get("logtype") not in known:
                        return self._send({"success": False, "error": {"code": 120}})
                    rows = CONNECTIONS if params["logtype"] in ("connection", "connlog") else [
                        {"time": "t", "who": "thomas", "descr": "cifs write /volume1/docs/a.txt"}]
                    return self._send({"success": True, "data": {"items": rows, "total": len(rows)}})
                if api == "SYNO.Core.Security.AutoBlock.Rules" and method == "list":
                    rows = fake.blocked if params["type"] == "deny" else []
                    return self._send({"success": True, "data": {"ip_info": rows, "total": len(rows)}})
                if api == "SYNO.Core.Security.AutoBlock.Rules":
                    return self._send({"success": True})
                if api == "SYNO.Core.Security.AutoBlock":
                    return self._send({"success": True, "data": {"enable": True, "attempts": 10, "within_mins": 5}})
                self._send({"success": False, "error": {"code": 102}})

        return Handler


@pytest.fixture(params=[True, False], ids=["dsm7", "older"])
def dsm(request):
    fake = FakeDsm(modern=request.param)
    yield fake
    fake.close()


def call(fake, name, args=None, allow_write=False, password="pw"):
    tools = sm.Tools(sm.DsmClient(fake.url, "admin", password, allow_write=allow_write))
    result = sm.Server(tools).call_tool(name, args or {})
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


def test_connection_log_finds_the_log_type(dsm):
    error, result = call(dsm, "connection_log", {"limit": 20})
    assert not error and len(result["entries"]) == 3
    assert result["logtype"] == ("connection" if dsm.modern else "connlog")
    error, result = call(dsm, "connection_log", {"failed_only": True, "search": "203.0.113.9"})
    assert not error and len(result["entries"]) == 2
    params = [c[2] for c in dsm.calls if c[0] == "SYNO.Core.SyslogClient.Log"][-1]
    assert params["keyword"] == "203.0.113.9" and params["dir"] == "desc" and params["limit"] == 100


def test_file_access_log_and_protocol(dsm):
    error, result = call(dsm, "file_access_log", {})
    assert not error and result["entries"][0]["who"] == "thomas"
    tools = sm.Tools(sm.DsmClient(dsm.url, "admin", "pw"))
    server = sm.Server(tools)
    server.call_tool("file_access_log", {})
    answer = json.loads(server.call_tool("file_access_log", {"protocol": "smb"})["content"][0]["text"])
    assert answer["logtype"] == ("cifs" if dsm.modern else "smbxfer")


def test_autoblock_reads(dsm):
    error, result = call(dsm, "autoblock_list", {})
    assert not error and result["list"] == "block" and result["entries"][0]["ip"] == "198.51.100.7"
    error, result = call(dsm, "autoblock_list", {"list": "allow"})
    assert not error and result["total"] == 0 and not result.get("entries")  # empty lists are left out
    error, result = call(dsm, "autoblock_settings")
    assert not error and result["attempts"] == 10


def test_writes_need_the_option(dsm):
    error, text = call(dsm, "block_ip", {"ips": ["203.0.113.9"]})
    assert error and "unknown tool" in text
    client = sm.DsmClient(dsm.url, "admin", "pw")
    with pytest.raises(sm.DsmError, match="read-only"):
        client.call("SYNO.Core.Security.AutoBlock.Rules", "create", 1, {}, write=True)
    assert not any(c[1] in ("create", "delete") for c in dsm.calls)


def test_block_and_unblock(dsm):
    error, result = call(dsm, "block_ip", {"ips": ["203.0.113.9", "198.51.100.0/24"], "days": 7,
                                             "confirm": "203.0.113.9, 198.51.100.0/24"}, allow_write=True)
    assert not error and result["expires"] == "after 7 day(s)"
    error, _ = call(dsm, "unblock_ip", {"ips": ["198.51.100.7"]}, allow_write=True)
    assert not error
    writes = [c for c in dsm.calls if c[1] in ("create", "delete")]
    assert writes[0][2] == {"type": "deny", "block_days": 7, "overwrite": True, "ip": ["203.0.113.9", "198.51.100.0/24"]}
    assert writes[1][2] == {"type": "deny", "ip": ["198.51.100.7"]}
    assert all(c[3] == "tok" for c in writes)  # the CSRF token of DSM 7.3.2+
    error, text = call(dsm, "block_ip", {"ips": ["not-an-ip"], "confirm": "not-an-ip"}, allow_write=True)
    assert error and "invalid IP" in text


def test_session_renewed_and_errors(dsm):
    tools = sm.Tools(sm.DsmClient(dsm.url, "admin", "pw"))
    server = sm.Server(tools)
    assert not server.call_tool("autoblock_settings", {})["isError"]
    dsm.drop_next = True
    assert not server.call_tool("autoblock_settings", {})["isError"]
    error, text = call(dsm, "autoblock_settings", password="wrong")
    assert error and "wrong account or password" in text


def test_stdio_end_to_end(dsm):
    env = dict(os.environ, PYTHONPATH=str(ROOT / "shared"), SYNOLOGY_URL=dsm.url,
               SYNOLOGY_USERNAME="admin", SYNOLOGY_PASSWORD="pw")
    requests = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "autoblock_list", "arguments": {}}},
    ]
    proc = subprocess.run([sys.executable, str(SERVER)], input="\n".join(json.dumps(r) for r in requests) + "\n",
                          capture_output=True, text=True, env=env, timeout=30)
    replies = {r["id"]: r for r in map(json.loads, proc.stdout.splitlines())}
    assert len(replies[2]["result"]["tools"]) == len(sm.TOOLS)
    assert "198.51.100.7" in replies[3]["result"]["content"][0]["text"]
    assert "pw" not in proc.stderr


def test_block_guards(dsm):
    for ips, expected in ((["192.168.0.10"], "local address"), (["10.1.0.0/8"], "local address"),
                          (["fe80::1"], "local address"), (["8.0.0.0/8"], "too wide")):
        error, text = call(dsm, "block_ip", {"ips": ips, "confirm": ips[0]}, allow_write=True)
        assert error and expected in text, text
    error, text = call(dsm, "block_ip", {"ips": ["203.0.113.9", "203.0.113.10"], "confirm": "203.0.113.9"},
                       allow_write=True)
    assert error and "203.0.113.10" in text
    assert not any(c[1] == "create" for c in dsm.calls)
