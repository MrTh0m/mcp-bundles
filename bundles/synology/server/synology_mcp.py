#!/usr/bin/env python3
"""MCP server (stdio) for Synology NAS running DSM 7: security logs and the
auto block list, the part the community Synology server does not cover.

Reads the Log Center (connection log: sign-ins, failed sign-ins, blocked
addresses; file transfer log: SMB, AFP, FTP, WebDAV, File Station...) and
the auto block list and settings. With SYNOLOGY_ALLOW_WRITE=true it can also
block or unblock IP addresses. Every tool calls a fixed DSM API: there is no
tool that calls an arbitrary API.

DSM shows the Log Center to administrators only: the account needs to be in
the administrators group. Use a dedicated account, without two-factor
authentication (it cannot be typed here), and keep it to this server.

Standard library only.

Environment:
  SYNOLOGY_URL          Address of DSM, e.g. https://192.168.1.10:5001 (required)
  SYNOLOGY_USERNAME     DSM account (required)
  SYNOLOGY_PASSWORD     Its password (required)
  SYNOLOGY_VERIFY_SSL   "false" to accept any certificate of DSM (default: checked)
  SYNOLOGY_CERT_FINGERPRINT  SHA-256 fingerprint of the certificate to trust (pinning)
  SYNOLOGY_ALLOW_WRITE  "true" to offer block_ip and unblock_ip
  SYNOLOGY_TIMEOUT      HTTP timeout in seconds (default 30)
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

import guards
import mcp_stdio
import tls
from mcp_stdio import read_only, schema

SERVER_INFO = {"name": "synology", "version": "1.2.2"}
SESSION = "MCPGateway"
# Session gone (timeout, displaced, unknown SID): log in again once.
SESSION_ERRORS = {106, 107, 119}
ERRORS = {
    100: "unknown error", 101: "missing or invalid parameter", 102: "the API does not exist on this DSM",
    103: "the method does not exist", 104: "this DSM does not support this version of the API",
    105: "permission denied: the account must be in the administrators group",
    106: "session timed out", 107: "session interrupted by a duplicate sign-in", 119: "session not found",
    400: "wrong account or password", 401: "account disabled", 402: "permission denied",
    403: "two-factor authentication required: use an account without it for this server",
    404: "two-factor code refused", 406: "two-factor authentication must be set up for this account",
    407: "this address is blocked by DSM (auto block)", 408: "the password has expired",
    409: "the password has expired and cannot be changed", 410: "the password must be changed",
}
# Log Center log types: the names of DSM 7 first, then those of older DSM.
LOG_TYPES = {
    "connection": ["connection", "connlog"],
    "file_transfer": ["ftp,filestation,webdav,cifs,tftp,afp,rsync",
                      "ftpxfer,dsmfmxfer,webdavxfer,smbxfer,tftpxfer,afpxfer"],
}
PROTOCOLS = {"smb": "cifs", "afp": "afp", "ftp": "ftp", "webdav": "webdav", "file_station": "filestation",
             "tftp": "tftp", "rsync": "rsync"}
FAILED = re.compile(r"fail|denied|blocked|invalid|wrong|échou|refus|bloqu", re.IGNORECASE)
MAX_LIMIT = 500


class DsmError(mcp_stdio.ToolError):
    """An error to report to the assistant as a failed tool call."""


def log(message: str) -> None:
    mcp_stdio.log("synology", message)


def check_ip(value: Any) -> str:
    """An IPv4 or IPv6 address, or a network in CIDR form."""
    text = str(value or "").strip()
    try:
        if "/" in text:
            ipaddress.ip_network(text, strict=False)
        else:
            ipaddress.ip_address(text)
    except ValueError:
        raise DsmError(f"invalid IP address: {text!r}") from None
    return text


# Addresses of the home network and of the NAS itself: blocking them can lock
# the user, the gateway or the NAS's own services out.
LOCAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
                                                 "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8", "fc00::/7",
                                                 "fe80::/10", "::1/128", "::/128")]
MIN_PREFIX = {4: 16, 6: 48}


def check_block(text: str) -> None:
    """Refuse to block local addresses or networks wider than /16 (/48 in IPv6)."""
    net = ipaddress.ip_network(text, strict=False)
    if any(net.version == local.version and net.overlaps(local) for local in LOCAL_NETS):
        raise guards.Refused(f"{text} is a local address (home network, loopback or link-local): blocking it "
                             "could lock out the user, the gateway or the NAS itself")
    if net.prefixlen < MIN_PREFIX[net.version]:
        raise guards.Refused(f"{text} is too wide: at most /{MIN_PREFIX[net.version]} at a time")


class DsmClient:
    """DSM Web API client: one session, renewed when DSM drops it."""

    def __init__(self, url: str, username: str, password: str, verify_ssl: bool = True, timeout: float = 30.0,
                 opener: Callable[..., Any] | None = None, allow_write: bool = False, cert_fingerprint: str = "") -> None:
        if not re.match(r"^https?://", url):
            raise DsmError("SYNOLOGY_URL must start with http:// or https://")
        self.base = url.rstrip("/")
        self.username, self.password = username, password
        self.timeout = timeout
        self.allow_write = allow_write
        self.context, self._open = tls.client(self.base, verify_ssl, cert_fingerprint, opener)
        self._sid = ""
        self._token = ""
        self._lock = threading.Lock()

    def _post(self, cgi: str, form: dict[str, Any], token: str = "") -> dict[str, Any]:
        data = urllib.parse.urlencode({k: v for k, v in form.items() if v is not None}).encode()
        headers = {"Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}
        if token:
            headers["X-SYNO-TOKEN"] = token
        request = urllib.request.Request(f"{self.base}/webapi/{cgi}", data=data, method="POST", headers=headers)
        try:
            with self._open(request, timeout=self.timeout, context=self.context) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raise DsmError(f"DSM answered HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            certificate = tls.explain(exc, self.base, "Certificate fingerprint")
            if certificate:
                raise DsmError(certificate) from None
            raise DsmError(f"cannot reach DSM at {self.base}: {getattr(exc, 'reason', exc)}") from None
        try:
            answer = json.loads(raw or b"{}")
        except ValueError:
            raise DsmError("DSM did not answer JSON") from None
        return answer if isinstance(answer, dict) else {}

    def _login(self) -> None:
        answer = self._post("auth.cgi", {
            "api": "SYNO.API.Auth", "version": 6, "method": "login", "account": self.username,
            "passwd": self.password, "session": SESSION, "format": "sid", "enable_syno_token": "yes",
        })
        if not answer.get("success"):
            code = (answer.get("error") or {}).get("code")
            raise DsmError(f"DSM sign-in refused ({code}): {ERRORS.get(code, 'error')}")
        data = answer.get("data") or {}
        self._sid, self._token = str(data.get("sid") or ""), str(data.get("synotoken") or "")
        if not self._sid:
            raise DsmError("DSM gave no session")

    def call(self, api: str, method: str, version: int = 1, params: dict[str, Any] | None = None,
             write: bool = False) -> Any:
        """Call a DSM API; parameter values are sent JSON-encoded, like the DSM web UI does."""
        if write and not self.allow_write:
            raise DsmError(f"refused: {api}/{method} (read-only server: allow changes in its settings)")
        form = {"api": api, "version": version, "method": method}
        form.update({k: json.dumps(v) for k, v in (params or {}).items()})
        for attempt in range(2):
            with self._lock:
                if not self._sid or attempt:
                    self._login()
                sid, token = self._sid, self._token
            answer = self._post("entry.cgi", {**form, "_sid": sid}, token)
            if answer.get("success"):
                return answer.get("data")
            code = (answer.get("error") or {}).get("code")
            if code in SESSION_ERRORS and attempt == 0:
                continue
            raise DsmError(f"{api}/{method}: {ERRORS.get(code, 'error')} ({code})")
        raise DsmError("DSM session refused")


# ---------------------------------------------------------------------- tools

LIMIT_ARG = {"type": "integer", "minimum": 1, "maximum": MAX_LIMIT, "description": "Maximum entries (default 100)"}
OFFSET_ARG = {"type": "integer", "minimum": 0, "description": "Entries to skip, newest first (default 0)"}
SEARCH_ARG = {"type": "string", "description": "Text to look for (user, IP address, file...)"}

TOOLS = [
    {"name": "connection_log", "title": "Connection log",
     "description": ("Log Center connection log of DSM, newest first: sign-ins to DSM, SMB, SSH, FTP, WebDAV and other "
                     "services, failed sign-ins and addresses blocked by auto block, with user, IP address and time. "
                     "Use failed_only to keep the failures and blocks."),
     "inputSchema": schema({"limit": LIMIT_ARG, "offset": OFFSET_ARG, "search": SEARCH_ARG,
                            "failed_only": {"type": "boolean", "description": "Only failures and blocks"}})},
    {"name": "file_access_log", "title": "File access log",
     "description": ("Log Center file transfer log of DSM, newest first: files read, written, renamed or deleted over "
                     "SMB, AFP, FTP, WebDAV, File Station, TFTP and rsync, with user, IP address and path. It only "
                     "holds what the file transfer logs of each service record (enabled in its settings)."),
     "inputSchema": schema({"limit": LIMIT_ARG, "offset": OFFSET_ARG, "search": SEARCH_ARG,
                            "protocol": {"type": "string", "enum": sorted(PROTOCOLS), "description": "Only this service"}})},
    {"name": "autoblock_list", "title": "Blocked IP addresses",
     "description": ("IP addresses of the block list of DSM (Security > Protection): blocked by auto block after too "
                     "many failed sign-ins, or added by hand, with when they were blocked and when the block expires. "
                     "With list='allow', the allow list instead."),
     "inputSchema": schema({"list": {"type": "string", "enum": ["block", "allow"], "description": "Default block"},
                            "limit": LIMIT_ARG, "offset": OFFSET_ARG})},
    {"name": "autoblock_settings", "title": "Auto block settings",
     "description": "Auto block settings of DSM: enabled or not, failed attempts and minutes before a block, expiry.",
     "inputSchema": schema()},
]
read_only(TOOLS)


def _write(tool: dict[str, Any], destructive: bool) -> dict[str, Any]:
    tool["annotations"] = {"title": tool["title"], "readOnlyHint": False, "destructiveHint": destructive,
                           "idempotentHint": True, "openWorldHint": False}
    return tool


IPS_ARG = {"type": "array", "items": {"type": "string"}, "minItems": 1, "maxItems": 100,
           "description": "IP addresses, or networks in CIDR form (e.g. 203.0.113.0/24)"}
WRITE_TOOLS = [
    _write({"name": "block_ip", "title": "Block IP addresses",
            "description": guards.describe(
                "Add IP addresses to the block list of DSM.",
                effect="they can no longer reach any service of the NAS (DSM, files, Drive, VPN...), at once.",
                before=("check in connection_log that these addresses really failed or attacked; tell the user "
                        "which addresses and why, and get their agreement."),
                rules=("'confirm' lists the addresses again; local addresses (home network, loopback, link-local) "
                       "and networks wider than /16 (/48 in IPv6) are refused."),
                after="autoblock_list shows them; prefer a duration ('days') to a block forever."),
            "inputSchema": schema({"ips": IPS_ARG,
                                   "days": {"type": "integer", "minimum": 0, "maximum": 3650,
                                            "description": "Days before the block expires; 0 or absent: never"},
                                   "confirm": {**guards.CONFIRM_ARG,
                                               "description": "The same addresses, repeated once the user agreed"}},
                                  ["ips", "confirm"])}, destructive=True),
    _write({"name": "unblock_ip", "title": "Unblock IP addresses",
            "description": guards.describe(
                "Remove IP addresses from the block list of DSM, e.g. a device of the home blocked by mistake.",
                effect="they can reach the NAS again, at once.",
                before="check in autoblock_list that they are there; for an unknown address, ask the user first.",
                after="autoblock_list no longer shows them."),
            "inputSchema": schema({"ips": IPS_ARG}, ["ips"])}, destructive=False),
]


def _limit(args: dict[str, Any]) -> int:
    return max(1, min(int(args.get("limit") or 100), MAX_LIMIT))


def _rows(data: Any) -> tuple[list[Any], Any]:
    """The rows of a DSM list answer and its total."""
    if isinstance(data, list):
        return data, len(data)
    data = data or {}
    for key in ("items", "logs", "ip_info", "data", "list"):
        if isinstance(data.get(key), list):
            return data[key], data.get("total", data.get("totalCount"))
    return [], data.get("total")


class Tools:
    def __init__(self, client: DsmClient) -> None:
        self.client = client
        self.log_types: dict[str, str] = {}  # the log type names this DSM accepted

    def call(self, name: str, args: dict[str, Any]) -> Any:
        allowed = TOOLS + (WRITE_TOOLS if self.client.allow_write else [])
        if name not in {t["name"] for t in allowed}:
            raise DsmError(f"unknown tool {name!r}")
        return getattr(self, "tool_" + name)(args)

    def _log(self, kind: str, args: dict[str, Any], only: str = "") -> dict[str, Any]:
        params = {"start": int(args.get("offset") or 0), "offset": int(args.get("offset") or 0),
                  "limit": _limit(args), "target": "LOCAL", "dir": "desc",
                  "keyword": str(args.get("search") or "")}
        candidates = [self.log_types[kind]] if kind in self.log_types else LOG_TYPES[kind]
        if only:
            candidates = [only]
        last: DsmError | None = None
        for logtype in candidates:
            try:
                data = self.client.call("SYNO.Core.SyslogClient.Log", "list", 1, {**params, "logtype": logtype})
            except DsmError as exc:
                if "(101)" not in str(exc) and "(120)" not in str(exc):
                    raise
                last = exc
                continue
            if not only:
                self.log_types[kind] = logtype
            rows, total = _rows(data)
            return {"logtype": logtype, "total": total, "entries": rows}
        raise last or DsmError("no log type accepted by this DSM")

    def tool_connection_log(self, args: dict[str, Any]) -> Any:
        result = self._log("connection", args)
        if args.get("failed_only"):
            result["entries"] = [e for e in result["entries"] if FAILED.search(json.dumps(e, ensure_ascii=False))]
            result["filtered"] = "failures and blocks only"
        return result

    def tool_file_access_log(self, args: dict[str, Any]) -> Any:
        protocol = args.get("protocol")
        if protocol and protocol not in PROTOCOLS:
            raise DsmError(f"unknown protocol {protocol!r}")
        if protocol and "file_transfer" in self.log_types:
            # Same naming as the accepted list: DSM 7 names or older names.
            modern = "," in self.log_types["file_transfer"] and "xfer" not in self.log_types["file_transfer"]
            only = PROTOCOLS[protocol] if modern else {"cifs": "smbxfer", "filestation": "dsmfmxfer"}.get(
                PROTOCOLS[protocol], PROTOCOLS[protocol] + "xfer")
            return self._log("file_transfer", args, only)
        result = self._log("file_transfer", args)
        if protocol:
            result["entries"] = [e for e in result["entries"]
                                 if PROTOCOLS[protocol] in json.dumps(e, ensure_ascii=False).lower()]
        return result

    def tool_autoblock_list(self, args: dict[str, Any]) -> Any:
        kind = "allow" if args.get("list") == "allow" else "deny"
        data = self.client.call("SYNO.Core.Security.AutoBlock.Rules", "list", 1,
                                {"offset": int(args.get("offset") or 0), "limit": _limit(args), "type": kind})
        rows, total = _rows(data)
        return {"list": "allow" if kind == "allow" else "block", "total": total, "entries": rows}

    def tool_autoblock_settings(self, args: dict[str, Any]) -> Any:
        return self.client.call("SYNO.Core.Security.AutoBlock", "get", 1)

    def tool_block_ip(self, args: dict[str, Any]) -> Any:
        ips = [check_ip(ip) for ip in args.get("ips") or []]
        if not ips:
            raise DsmError("give the IP addresses to block")
        for ip in ips:
            check_block(ip)
        guards.confirm_all(args, ips, what="addresses")
        days = int(args.get("days") or 0)
        self.client.call("SYNO.Core.Security.AutoBlock.Rules", "create", 1,
                         {"type": "deny", "block_days": days, "overwrite": True, "ip": ips}, write=True)
        return {"ok": True, "blocked": ips, "expires": f"after {days} day(s)" if days else "never"}

    def tool_unblock_ip(self, args: dict[str, Any]) -> Any:
        ips = [check_ip(ip) for ip in args.get("ips") or []]
        if not ips:
            raise DsmError("give the IP addresses to unblock")
        self.client.call("SYNO.Core.Security.AutoBlock.Rules", "delete", 1, {"type": "deny", "ip": ips}, write=True)
        return {"ok": True, "unblocked": ips}


SCOPE = ("Security of a Synology NAS (DSM 7): connection log (sign-ins, failures, blocks), file transfer "
         "log, auto block list and settings.")
INSTRUCTIONS = SCOPE + " Read only."
INSTRUCTIONS_WRITE = guards.rules(
    SCOPE + " block_ip and unblock_ip change the NAS at once.",
    guards.RULE_AGREEMENT,
    "Block only addresses seen failing or attacking in connection_log, never because of one failed sign-in of a "
    "known user; prefer a block with a duration.",
    "Never block the home network, the gateway, or the address the user connects from: the server refuses "
    "local addresses, but not a public address of the home.")


def Server(tools: Tools) -> mcp_stdio.Server:  # noqa: N802
    writes = tools.client.allow_write
    text = INSTRUCTIONS_WRITE if writes else INSTRUCTIONS
    return mcp_stdio.Server(TOOLS + (WRITE_TOOLS if writes else []), tools.call, SERVER_INFO, text, "synology")


def main() -> int:
    env = os.environ
    missing = [k for k in ("SYNOLOGY_URL", "SYNOLOGY_USERNAME", "SYNOLOGY_PASSWORD") if not env.get(k, "").strip()]
    if missing:
        log("missing settings: " + ", ".join(missing))
        return 2
    try:
        client = DsmClient(env["SYNOLOGY_URL"].strip(), env["SYNOLOGY_USERNAME"].strip(), env["SYNOLOGY_PASSWORD"],
                           tls.parse_flag(env.get("SYNOLOGY_VERIFY_SSL"), True),
                           float(env.get("SYNOLOGY_TIMEOUT") or 30),
                           allow_write=env.get("SYNOLOGY_ALLOW_WRITE", "").strip().lower() == "true",
                           cert_fingerprint=env.get("SYNOLOGY_CERT_FINGERPRINT", ""))
    except (DsmError, ValueError) as exc:
        log(str(exc))
        return 2
    log(f"ready, DSM {client.base} ({'read and write' if client.allow_write else 'read-only'})")
    Server(Tools(client)).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
