#!/usr/bin/env python3
"""MCP server (stdio) for Freebox servers running Freebox OS: reads, and
writes when they are allowed.

Uses the official Freebox OS API. The application is paired once: the server
asks for an authorization, which is accepted on the screen of the Freebox,
and keeps the application token in the add-on data. The Freebox password is
never used.

By default it only reads: requests are GET, apart from the authorization and
session requests and the history (RRD) query, which the API defines as POST
even though it changes nothing. With FREEBOX_ALLOW_WRITE=true it also offers
write tools (Wi-Fi, guest access, port forwarding, DHCP, parental control,
call log, reboot); each one may only send the method and path listed in
WRITE_ROUTES. There is no tool that calls an arbitrary path.

Standard library only, like the rest of the add-on.

Environment:
  FREEBOX_URL          Address of the Freebox (default http://mafreebox.freebox.fr)
  FREEBOX_VERIFY_SSL   "false" to accept any certificate with https (default: checked)
  FREEBOX_CERT_FINGERPRINT  SHA-256 fingerprint of the certificate to trust (pinning)
  FREEBOX_TOKEN_FILE   Where the application token is kept
                       (default ~/freebox_token.json)
  FREEBOX_DEVICE_NAME  Name shown on the Freebox for this application
  FREEBOX_TIMEOUT      HTTP timeout in seconds (default 20)
  FREEBOX_ALLOW_WRITE  "true" to offer the write tools (default: read only)
  FREEBOX_MAINTENANCE_WINDOW  hours when a reboot may start, e.g. "01:00-06:00 Europe/Paris" (empty: any time)
"""

from __future__ import annotations

import contextlib
import fcntl
import hashlib
import hmac
import json
import os
import re
import secrets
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

SERVER_INFO = {"name": "freebox", "version": "1.3.1"}
APP_ID = "fr.mcpgateway.readonly"
APP_NAME = "MCP Gateway (lecture seule)"
APP_NAME_WRITE = "MCP Gateway"  # when writes are allowed, at pairing time
APP_VERSION = "1.0.0"
# Session errors after which a new session is opened once.
SESSION_ERRORS = {"auth_required", "invalid_session", "invalid_token", "session_expired"}
POST_PATHS = {"/login/authorize/", "/login/session/", "/rrd/"}
# The only changes the write tools may send, when writes are allowed.
WRITE_ROUTES = [(method, re.compile(pattern)) for method, pattern in (
    ("PUT", r"^/wifi/config/$"),
    ("PUT", r"^/wifi/bss/[^/]+$"),
    ("POST", r"^/wifi/custom_key/$"),
    ("DELETE", r"^/wifi/custom_key/\d+$"),
    ("POST", r"^/system/reboot/$"),
    ("POST", r"^/fw/redir/$"),
    ("PUT", r"^/fw/redir/\d+$"),
    ("DELETE", r"^/fw/redir/\d+$"),
    ("POST", r"^/dhcp/static_lease/$"),
    ("DELETE", r"^/dhcp/static_lease/[^/]+$"),
    ("POST", r"^/parental/filter/$"),
    ("PUT", r"^/parental/filter/\d+$"),
    ("DELETE", r"^/parental/filter/\d+$"),
    ("POST", r"^/call/log/mark_all_as_read/$"),
    ("PUT", r"^/call/log/\d+$"),
    ("DELETE", r"^/call/log/\d+$"),
)]
RRD_DBS = ("net", "temp", "dsl", "switch")


class FreeboxError(mcp_stdio.ToolError):
    """An error to report to the assistant as a failed tool call."""


def log(message: str) -> None:
    mcp_stdio.log("freebox", message)


class TokenStore:
    """Application tokens kept on disk, per Freebox (uid), with a file lock.

    The add-on may run the server twice at the same time (the Test button and
    the gateway): the lock makes sure only one authorization is requested.
    """

    def __init__(self, path: str) -> None:
        self.path = path

    @contextlib.contextmanager
    def locked(self):
        os.makedirs(os.path.dirname(self.path) or ".", exist_ok=True)
        with open(self.path + ".lock", "a+") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX)
            try:
                yield
            finally:
                fcntl.flock(lock, fcntl.LOCK_UN)

    def read(self) -> dict[str, Any]:
        try:
            with open(self.path, encoding="utf-8") as fh:
                data = json.load(fh)
            return data if isinstance(data, dict) else {}
        except (OSError, ValueError):
            return {}

    def get(self, uid: str) -> dict[str, Any]:
        return dict(self.read().get(uid) or {})

    def put(self, uid: str, entry: dict[str, Any] | None) -> None:
        data = self.read()
        if entry is None:
            data.pop(uid, None)
        else:
            data[uid] = entry
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh)
        os.replace(tmp, self.path)


class FreeboxClient:
    def __init__(self, url: str, store: TokenStore, device_name: str = "MCP Gateway",
                 verify_ssl: bool = True, timeout: float = 20.0,
                 opener: Callable[..., Any] | None = None, allow_write: bool = False, cert_fingerprint: str = "") -> None:
        self.allow_write = allow_write
        self.app_name = APP_NAME_WRITE if allow_write else APP_NAME
        if not re.match(r"^https?://", url):
            raise FreeboxError("FREEBOX_URL must start with http:// or https://")
        self.base = url.rstrip("/")
        self.store = store
        self.device_name = device_name
        self.timeout = timeout
        self.context, self._open = tls.client(self.base, verify_ssl, cert_fingerprint, opener)
        self._lock = threading.Lock()
        self._discovery: dict[str, Any] = {}
        self._session = ""
        self.permissions: dict[str, Any] = {}

    # -------------------------------------------------------------- transport

    def _http(self, method: str, url: str, body: Any = None, session: str = "") -> Any:
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if session:
            headers["X-Fbx-App-Auth"] = session
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._open(request, timeout=self.timeout, context=self.context) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            if not raw:
                raise FreeboxError(f"the Freebox answered HTTP {exc.code}") from None
        except (urllib.error.URLError, OSError) as exc:
            certificate = tls.explain(exc, self.base, "Certificate fingerprint")
            if certificate:
                raise FreeboxError(certificate) from None
            reason = getattr(exc, "reason", exc)
            raise FreeboxError(f"cannot reach the Freebox at {self.base}: {reason}") from None
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise FreeboxError("the Freebox did not answer JSON") from None

    def discovery(self) -> dict[str, Any]:
        """GET /api_version: model, API version and unique id (no session)."""
        if not self._discovery:
            info = self._http("GET", self.base + "/api_version")
            if not info.get("uid") or not info.get("api_version"):
                raise FreeboxError(f"{self.base} does not look like a Freebox (no /api_version)")
            self._discovery = info
        return self._discovery

    def _api(self, path: str) -> str:
        info = self.discovery()
        major = str(info["api_version"]).lstrip("v").split(".")[0]
        base = "/" + str(info.get("api_base_url") or "/api/").strip("/") + "/"
        return f"{self.base}{base}v{major}{path}"

    def _raw(self, method: str, path: str, body: Any = None, session: str = "") -> Any:
        if method != "GET" and path not in POST_PATHS:
            writable = self.allow_write and any(m == method and r.match(path) for m, r in WRITE_ROUTES)
            if not writable:
                raise FreeboxError(f"refused: {method} {path} (read-only server)" if not self.allow_write
                                   else f"refused: {method} {path} is not a write this server makes")
        return self._http(method, self._api(path), body, session)

    # ----------------------------------------------------------------- pairing

    def _app(self) -> dict[str, str]:
        return {"app_id": APP_ID, "app_name": self.app_name, "app_version": APP_VERSION,
                "device_name": self.device_name}

    def request_authorization(self) -> dict[str, Any]:
        """Ask the Freebox for an application token (to accept on its screen)."""
        answer = self._raw("POST", "/login/authorize/", self._app())
        if not answer.get("success"):
            raise FreeboxError(f"authorization request refused: {answer.get('msg') or answer.get('error_code')}")
        result = answer.get("result") or {}
        info = self.discovery()
        entry = {"app_token": result.get("app_token"), "track_id": result.get("track_id"),
                 "status": "pending", "requested": int(time.time()),
                 "model": info.get("box_model_name") or info.get("box_model")}
        self.store.put(info["uid"], entry)
        return entry

    def pairing_step(self) -> str:
        """One step of the pairing, for the watcher: ask when nothing is
        saved (first start, or "Pair again" on the page), follow a pending
        request, and return the status saved for this Freebox."""
        uid = self.discovery()["uid"]
        with self.store.locked():
            entry = self.store.get(uid)
            if not entry:
                entry = self.request_authorization()
            if entry.get("status") == "pending" and entry.get("track_id") is not None:
                answer = self._raw("GET", f"/login/authorize/{int(entry['track_id'])}")
                status = str((answer.get("result") or {}).get("status") or "unknown")
                if status != "pending":
                    entry["status"] = status
                    if status == "granted":
                        entry["granted"] = int(time.time())
                    self.store.put(uid, entry)
            return str(entry.get("status") or "unknown")

    def ensure_authorized(self, request: bool = True) -> dict[str, Any]:
        """Return the granted token entry, or raise a FreeboxError explaining what to do."""
        uid = self.discovery()["uid"]
        with self.store.locked():
            entry = self.store.get(uid)
            if entry.get("status") == "pending" and entry.get("track_id") is not None:
                answer = self._raw("GET", f"/login/authorize/{int(entry['track_id'])}")
                status = str((answer.get("result") or {}).get("status") or "unknown")
                if status != entry["status"]:
                    entry["status"] = status
                    if status == "granted":
                        entry["granted"] = int(time.time())
                    self.store.put(uid, entry)
            status = entry.get("status")
            if status == "granted" and entry.get("app_token"):
                return entry
            if status == "pending":
                raise FreeboxError(
                    f"waiting for the authorization of \"{self.app_name}\": accept it on the screen of the "
                    "Freebox (Freebox Server), then ask again")
            if not request:
                raise FreeboxError("the application is not authorized on the Freebox yet")
            self.request_authorization()
        hint = {"denied": "it was refused on the Freebox", "timeout": "it was not accepted in time",
                "unknown": "the Freebox forgot it"}.get(str(status), "")
        raise FreeboxError(
            ("A new authorization was requested" + (f" ({hint})" if hint else "") + ": accept "
             f"\"{self.app_name}\" on the screen of the Freebox (Freebox Server), then ask again"))

    def _open_session(self) -> str:
        entry = self.ensure_authorized()
        login = self._raw("GET", "/login/")
        challenge = str((login.get("result") or {}).get("challenge") or "")
        password = hmac.new(str(entry["app_token"]).encode(), challenge.encode(), hashlib.sha1).hexdigest()
        answer = self._raw("POST", "/login/session/", {"app_id": APP_ID, "password": password})
        if not answer.get("success"):
            code = answer.get("error_code")
            if code in ("invalid_token", "pending_token"):
                with self.store.locked():
                    self.store.put(self.discovery()["uid"], None)
                raise FreeboxError("the Freebox no longer knows this application (revoked?): ask again to pair it")
            raise FreeboxError(f"cannot open a session: {answer.get('msg') or code}")
        result = answer.get("result") or {}
        self._session = str(result.get("session_token") or "")
        self.permissions = result.get("permissions") or {}
        return self._session

    def call(self, method: str, path: str, body: Any = None) -> Any:
        """API call with a session, reopened once when it expired."""
        for attempt in range(2):
            with self._lock:
                session = self._session if self._session and attempt == 0 else self._open_session()
            answer = self._raw(method, path, body, session)
            if answer.get("success"):
                return answer.get("result")
            code = answer.get("error_code")
            if code in SESSION_ERRORS and attempt == 0:
                self._session = ""
                continue
            if code == "insufficient_rights":
                needed = answer.get("missing_right") or "?"
                raise FreeboxError(f"{path}: the application lacks the '{needed}' right "
                                   "(Freebox OS > Settings > Access management > Applications)")
            raise FreeboxError(f"{path}: {answer.get('msg') or code}")
        raise FreeboxError(f"{path}: session refused")

    def get(self, path: str) -> Any:
        return self.call("GET", path)


# ---------------------------------------------------------------------- tools

HOURS_ARG = {"type": "integer", "minimum": 1, "maximum": 720, "description": "How far back, default 24"}
TOOLS = read_only([
    {"name": "get_box_info", "title": "Freebox info",
     "description": "Model, firmware, uptime, temperatures, fans, disk, network mode (router or bridge) "
                    "and the rights granted to this application.",
     "inputSchema": schema()},
    {"name": "get_connection", "title": "Internet connection",
     "description": "Internet connection: state, media (fibre, xDSL, 4G backup), public IPv4/IPv6, "
                    "current and maximum rates, traffic counters, and fibre (SFP) or xDSL line details.",
     "inputSchema": schema()},
    {"name": "get_history", "title": "History",
     "description": "History recorded by the Freebox: 'net' (rates up/down), 'temp' (temperatures, fans), "
                    "'dsl' (xDSL line) or 'switch' (switch port rates).",
     "inputSchema": schema({"db": {"type": "string", "enum": list(RRD_DBS), "description": "Default net"},
                            "hours": HOURS_ARG,
                            "points": {"type": "integer", "minimum": 10, "maximum": 500,
                                       "description": "Maximum number of points returned, default 100"}})},
    {"name": "list_lan_hosts", "title": "Network devices",
     "description": "Devices seen on the Freebox network, with name, MAC, IP, vendor and last activity. "
                    "Empty when the Freebox is in bridge mode.",
     "inputSchema": schema({"active_only": {"type": "boolean", "description": "Only devices active now, default true"},
                            "search": {"type": "string", "description": "Filter on name, MAC, IP or vendor"}})},
    {"name": "get_wifi", "title": "Wi-Fi",
     "description": "Wi-Fi state, access points (band, channel, state) and networks (SSID, security). "
                    "Wi-Fi keys are never returned.",
     "inputSchema": schema()},
    {"name": "list_dhcp_leases", "title": "DHCP leases",
     "description": "DHCP configuration, dynamic and static leases of the Freebox (router mode).",
     "inputSchema": schema()},
    {"name": "list_port_forwards", "title": "Port forwarding",
     "description": "Port forwarding rules of the Freebox (router mode).",
     "inputSchema": schema()},
    {"name": "get_switch_status", "title": "Switch ports",
     "description": "Ethernet ports of the Freebox: link, speed, duplex and connected MAC addresses.",
     "inputSchema": schema()},
    {"name": "list_guest_wifi_access", "title": "Guest Wi-Fi access",
     "description": "Guest Wi-Fi access codes of the Freebox, with their remaining time and uses. The codes are hidden.",
     "inputSchema": schema()},
    {"name": "list_parental_filters", "title": "Parental control",
     "description": "Parental control rules: devices (MAC), mode (allowed, denied, web only) and schedule. Needs the 'parental' right.",
     "inputSchema": schema()},
    {"name": "list_calls", "title": "Call log",
     "description": "Recent calls of the Freebox phone line. Needs the 'calls' right for the application.",
     "inputSchema": schema({"limit": {"type": "integer", "minimum": 1, "maximum": 500, "description": "Default 50"}})},
])


def _write(tool: dict[str, Any], destructive: bool, idempotent: bool = False) -> dict[str, Any]:
    tool["annotations"] = {"title": tool["title"], "readOnlyHint": False, "destructiveHint": destructive,
                           "idempotentHint": idempotent, "openWorldHint": False}
    return tool


ID_ARG = {"type": "integer", "minimum": 0, "description": "Id, as listed by the matching list tool"}
ENABLED_ARG = {"type": "boolean"}
MAC_LIST = {"type": "array", "items": {"type": "string"}, "minItems": 1, "description": "MAC addresses, e.g. AA:BB:CC:DD:EE:FF"}
CONFIRM = guards.CONFIRM_ARG
CUTS_REMOTE = "and remote access to the home, this server included"
WRITE_TOOLS = [
    _write({"name": "set_wifi_enabled", "title": "Wi-Fi on or off",
            "description": guards.describe(
                "Turn the whole Wi-Fi of the Freebox on or off.",
                effect="off cuts every wireless device of the home at once, until it is turned on again.",
                before="tell the user; turning it off from outside the home may leave no way to turn it on but the box.",
                rules="turning it off needs 'confirm': \"Wi-Fi\".",
                after="get_wifi shows the state."),
            "inputSchema": schema({"enabled": ENABLED_ARG, "confirm": CONFIRM}, ["enabled"])}, True, True),
    _write({"name": "set_wifi_network_enabled", "title": "Wi-Fi network on or off",
            "description": guards.describe(
                "Turn one Wi-Fi network (BSS, id from get_wifi) on or off.",
                effect="off cuts the devices connected to that network.",
                rules="turning it off needs 'confirm': the name (SSID) of the network, or its id.",
                after="get_wifi shows the state."),
            "inputSchema": schema({"network_id": {"type": "string", "description": "BSS id from get_wifi, e.g. 00:24:D4:AA:BB:CC"},
                                   "enabled": ENABLED_ARG, "confirm": CONFIRM}, ["network_id", "enabled"])}, True, True),
    _write({"name": "create_guest_wifi_access", "title": "Create guest Wi-Fi access",
            "description": guards.describe(
                "Create a guest Wi-Fi access code and return it, to give to a visitor.",
                effect="a new code lets devices join the guest Wi-Fi.",
                before="prefer a limited duration and internet_only (the defaults).",
                after="give the code to the user only; list_guest_wifi_access lists the codes."),
            "inputSchema": schema({"description": {"type": "string", "description": "Who it is for"},
                                   "hours": {"type": "integer", "minimum": 0, "maximum": 8760, "description": "Validity in hours, 0 = no limit (default 24)"},
                                   "max_uses": {"type": "integer", "minimum": 0, "maximum": 100, "description": "Devices allowed, 0 = no limit (default 0)"},
                                   "internet_only": {"type": "boolean", "description": "Only Internet, no access to the home network (default true)"},
                                   "code": {"type": "string", "minLength": 8, "maxLength": 63, "description": "Code to use; generated when omitted"}},
                                  ["description"])}, False),
    _write({"name": "delete_guest_wifi_access", "title": "Delete guest Wi-Fi access",
            "description": guards.describe(
                "Delete a guest Wi-Fi access code (id from list_guest_wifi_access).",
                effect="the devices using that code lose the guest Wi-Fi."),
            "inputSchema": schema({"id": ID_ARG}, ["id"])}, True, True),
    _write({"name": "add_port_forward", "title": "Add port forwarding",
            "description": guards.describe(
                "Forward ports of the public IP to a device of the network (router mode only).",
                effect="the device becomes reachable from the Internet on that port, at once.",
                before=("check that the device and its service are meant to be exposed; prefer one port to a range "
                        "and a source_ip when the caller is known; tell the user what will be exposed."),
                after="list_port_forwards shows the rule."),
            "inputSchema": schema({"lan_ip": {"type": "string", "description": "Device IPv4"},
                                   "lan_port": {"type": "integer", "minimum": 1, "maximum": 65535},
                                   "wan_port": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "First public port"},
                                   "wan_port_end": {"type": "integer", "minimum": 1, "maximum": 65535, "description": "Last public port (default wan_port)"},
                                   "protocol": {"type": "string", "enum": ["tcp", "udp"], "description": "Default tcp"},
                                   "comment": {"type": "string"},
                                   "source_ip": {"type": "string", "description": "Only from this IP (default any)"}},
                                  ["lan_ip", "lan_port", "wan_port"])}, False),
    _write({"name": "set_port_forward_enabled", "title": "Port forwarding on or off",
            "description": guards.describe(
                "Enable or disable a port forwarding rule (id from list_port_forwards).",
                effect="off cuts the access from the Internet to that service, " + CUTS_REMOTE + " if it goes through it.",
                rules="turning it off needs 'confirm': the public port of the rule, its comment or its id.",
                after="list_port_forwards shows the state."),
            "inputSchema": schema({"id": ID_ARG, "enabled": ENABLED_ARG, "confirm": CONFIRM}, ["id", "enabled"])}, True, True),
    _write({"name": "delete_port_forward", "title": "Delete port forwarding",
            "description": guards.describe(
                "Delete a port forwarding rule (id from list_port_forwards).",
                effect="cuts the access from the Internet to that service, " + CUTS_REMOTE + " if it goes through it.",
                before="read the rule in list_port_forwards and say which service it serves.",
                rules="'confirm': the public port of the rule, its comment or its id."),
            "inputSchema": schema({"id": ID_ARG, "confirm": CONFIRM}, ["id", "confirm"])}, True, True),
    _write({"name": "add_dhcp_static_lease", "title": "Add DHCP reservation",
            "description": guards.describe(
                "Always give the same IP to a device (router mode only).",
                effect="applies when the device renews its address.",
                before="check in list_dhcp_leases that the IP is free."),
            "inputSchema": schema({"mac": {"type": "string"}, "ip": {"type": "string"}, "comment": {"type": "string"}},
                                  ["mac", "ip"])}, False),
    _write({"name": "delete_dhcp_static_lease", "title": "Delete DHCP reservation",
            "description": guards.describe(
                "Delete a DHCP reservation (id from list_dhcp_leases, usually the MAC address).",
                effect="the device may get another IP at its next renewal: what reaches it by IP (port forwarding, "
                       "rules) can break."),
            "inputSchema": schema({"id": {"type": "string"}}, ["id"])}, True, True),
    _write({"name": "block_devices", "title": "Block devices",
            "description": guards.describe(
                "Cut the Internet access of devices with a parental control rule. Needs the 'parental' right.",
                effect="the devices lose the Internet at once, until the rule is changed or deleted.",
                before="identify the devices in list_lan_hosts and name them to the user.",
                rules="'confirm' lists the MAC addresses again.",
                after="list_parental_filters shows the rule; delete_parental_filter lifts it."),
            "inputSchema": schema({"macs": MAC_LIST, "description": {"type": "string"}, "confirm": CONFIRM},
                                  ["macs", "confirm"])}, True),
    _write({"name": "set_parental_filter_mode", "title": "Parental control mode",
            "description": guards.describe(
                "Set the mode of a parental control rule: 'allowed', 'denied', 'webonly', or 'schedule' to follow its planning.",
                effect="'denied' cuts the Internet of the devices of the rule at once.",
                rules="'denied' needs 'confirm': the description of the rule or its id.",
                after="list_parental_filters shows the mode."),
            "inputSchema": schema({"id": ID_ARG, "mode": {"type": "string", "enum": ["allowed", "denied", "webonly", "schedule"]},
                                   "confirm": CONFIRM}, ["id", "mode"])}, True, True),
    _write({"name": "delete_parental_filter", "title": "Delete parental control rule",
            "description": guards.describe(
                "Delete a parental control rule (id from list_parental_filters).",
                effect="the devices of the rule get full Internet access again: check with the user that it is wanted."),
            "inputSchema": schema({"id": ID_ARG}, ["id"])}, True, True),
    _write({"name": "mark_calls_read", "title": "Mark calls as read",
            "description": "Mark one call (id) or every call of the call log as read. Needs the 'calls' right.",
            "inputSchema": schema({"id": ID_ARG})}, False, True),
    _write({"name": "delete_call", "title": "Delete a call",
            "description": guards.describe("Delete one call of the call log. Needs the 'calls' right.",
                                           effect="the call is gone for good."),
            "inputSchema": schema({"id": ID_ARG}, ["id"])}, True, True),
    _write({"name": "reboot_freebox", "title": "Reboot the Freebox",
            "description": guards.describe(
                "Reboot the Freebox Server.",
                effect="Internet, phone and TV are cut for a few minutes, " + CUTS_REMOTE + ".",
                before="only when the user can wait for it to come back, ideally from home.",
                rules="'confirm': \"Freebox\"; refused outside the maintenance window, if one is set.",
                after="get_box_info answers again once it is back (uptime restarts)."),
            "inputSchema": schema({"confirm": CONFIRM}, ["confirm"])}, True),
]


def _int(args: dict[str, Any], key: str, default: int, low: int, high: int) -> int:
    try:
        return max(low, min(int(args.get(key) or default), high))
    except (TypeError, ValueError):
        raise FreeboxError(f"'{key}' must be a number") from None


def _thin(rows: list[Any], points: int) -> list[Any]:
    """Keep at most `points` rows, evenly spread, always with the last one."""
    if len(rows) <= points:
        return rows
    step = len(rows) / points
    picked = [rows[int(i * step)] for i in range(points - 1)]
    return picked + [rows[-1]]


def _host(host: dict[str, Any], interface: str) -> dict[str, Any]:
    l3 = host.get("l3connectivities") or []
    return {
        "name": host.get("primary_name"),
        "mac": (host.get("l2ident") or {}).get("id"),
        "ips": [c.get("addr") for c in l3 if c.get("active", True) and c.get("addr")],
        "vendor": host.get("vendor_name"),
        "type": host.get("host_type"),
        "active": host.get("active"),
        "reachable": host.get("reachable"),
        "lastActivity": host.get("last_activity"),
        "interface": interface,
    }


class Tools:
    def __init__(self, client: FreeboxClient, window: guards.Window | None = None) -> None:
        self.client = client
        self.window = window or guards.Window("")

    def _names(self, list_path: str, ident: Any, *keys: str) -> list[Any]:
        """The id of an object and its labels (from its list), to check 'confirm'."""
        names: list[Any] = [ident]
        try:
            rows = self.client.get(list_path) or []
        except FreeboxError:
            return names
        for row in rows if isinstance(rows, list) else []:
            if str(row.get("id")) == str(ident):
                for key in keys:
                    value = row
                    for part in key.split("."):
                        value = value.get(part) if isinstance(value, dict) else None
                    if value not in (None, ""):
                        names.append(value)
        return names

    def call(self, name: str, args: dict[str, Any]) -> Any:
        return getattr(self, "tool_" + name)(args)

    def _optional(self, path: str) -> Any:
        try:
            return self.client.get(path)
        except FreeboxError as exc:
            return {"error": str(exc)}

    def _mode(self) -> str:
        lan = self._optional("/lan/config/")
        return str(lan.get("type") or lan.get("mode") or "") if isinstance(lan, dict) else ""

    def tool_get_box_info(self, args: dict[str, Any]) -> Any:
        info = self.client.discovery()
        system = self.client.get("/system/")
        return {
            "model": info.get("box_model_name") or info.get("box_model") or info.get("device_name"),
            "apiVersion": info.get("api_version"),
            "system": system,
            "networkMode": self._mode(),
            "applicationRights": self.client.permissions,
            "note": ("This application can change settings: remove the 'settings' right in Freebox OS "
                     "(Settings > Access management > Applications) to keep it read-only on the Freebox side too.")
            if self.client.permissions.get("settings") else "",
        }

    def tool_get_connection(self, args: dict[str, Any]) -> Any:
        status = self.client.get("/connection/") or {}
        out: dict[str, Any] = {"status": status, "config": self._optional("/connection/config/")}
        media = str(status.get("media") or "").lower()
        if media == "ftth":
            out["ftth"] = self._optional("/connection/ftth/")
        elif media == "xdsl":
            out["xdsl"] = self._optional("/connection/xdsl/")
        return out

    def tool_get_history(self, args: dict[str, Any]) -> Any:
        db = args.get("db") or "net"
        if db not in RRD_DBS:
            raise FreeboxError(f"'db' must be one of {', '.join(RRD_DBS)}")
        end = int(time.time())
        start = end - _int(args, "hours", 24, 1, 720) * 3600
        result = self.client.call("POST", "/rrd/", {"db": db, "date_start": start, "date_end": end}) or {}
        rows = result.get("data") or []
        return {"db": db, "dateStart": result.get("date_start", start), "dateEnd": result.get("date_end", end),
                "pointsAvailable": len(rows), "data": _thin(rows, _int(args, "points", 100, 10, 500))}

    def tool_list_lan_hosts(self, args: dict[str, Any]) -> Any:
        active_only = args.get("active_only", True) is not False
        needle = str(args.get("search") or "").strip().lower()
        hosts = []
        for iface in self.client.get("/lan/browser/interfaces/") or []:
            name = str(iface.get("name") or "")
            if not name or not iface.get("host_count", 1):
                continue
            for host in self.client.get(f"/lan/browser/{urllib.parse.quote(name, safe='')}/") or []:
                row = _host(host, name)
                if active_only and not row["active"]:
                    continue
                if needle and needle not in json.dumps(row, ensure_ascii=False).lower():
                    continue
                hosts.append(row)
        out: dict[str, Any] = {"hosts": hosts, "count": len(hosts)}
        if self._mode() == "bridge":
            out["note"] = "The Freebox is in bridge mode: devices are seen by the router behind it."
        return out

    def tool_get_wifi(self, args: dict[str, Any]) -> Any:
        aps = self._optional("/wifi/ap/")
        out = {"config": self._optional("/wifi/config/"), "accessPoints": aps, "networks": self._optional("/wifi/bss/")}
        if isinstance(aps, list):
            out["stationsPerAccessPoint"] = {}
            for ap in aps:
                stations = self._optional(f"/wifi/ap/{int(ap.get('id', 0))}/stations/")
                out["stationsPerAccessPoint"][str(ap.get("name") or ap.get("id"))] = (
                    len(stations) if isinstance(stations, list) else stations)
        return out

    def tool_list_dhcp_leases(self, args: dict[str, Any]) -> Any:
        return {"networkMode": self._mode(), "config": self._optional("/dhcp/config/"),
                "dynamic": self._optional("/dhcp/dynamic_lease/"), "static": self._optional("/dhcp/static_lease/")}

    def tool_list_port_forwards(self, args: dict[str, Any]) -> Any:
        return {"networkMode": self._mode(), "rules": self.client.get("/fw/redir/") or []}

    def tool_get_switch_status(self, args: dict[str, Any]) -> Any:
        return self.client.get("/switch/status/") or []

    def tool_list_calls(self, args: dict[str, Any]) -> Any:
        calls = self.client.get("/call/log/") or []
        return calls[:_int(args, "limit", 50, 1, 500)]

    def tool_list_guest_wifi_access(self, args: dict[str, Any]) -> Any:
        return self.client.get("/wifi/custom_key/") or []

    def tool_list_parental_filters(self, args: dict[str, Any]) -> Any:
        return self.client.get("/parental/filter/") or []

    # ---------------------------------------------------------------- writes

    def _id(self, args: dict[str, Any], key: str = "id") -> int:
        try:
            return int(args[key])
        except (KeyError, TypeError, ValueError):
            raise FreeboxError(f"'{key}' must be a number") from None

    def tool_set_wifi_enabled(self, args: dict[str, Any]) -> Any:
        if not args.get("enabled"):
            guards.confirm(args, "Wi-Fi", "wifi", what="word")
        return self.client.call("PUT", "/wifi/config/", {"enabled": bool(args.get("enabled"))})

    def tool_set_wifi_network_enabled(self, args: dict[str, Any]) -> Any:
        bss = urllib.parse.quote(str(args.get("network_id") or ""), safe=":")
        if not bss:
            raise FreeboxError("'network_id' is required")
        if not args.get("enabled"):
            guards.confirm(args, *self._names("/wifi/bss/", args.get("network_id"), "config.ssid"),
                           what="network id or name")
        return self.client.call("PUT", f"/wifi/bss/{bss}", {"config": {"enabled": bool(args.get("enabled"))}})

    def tool_create_guest_wifi_access(self, args: dict[str, Any]) -> Any:
        code = str(args.get("code") or "") or "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(12))
        if not 8 <= len(code) <= 63:
            raise FreeboxError("'code' must be 8 to 63 characters long")
        params = {"description": str(args.get("description") or "Guest"),
                  "duration": _int(args, "hours", 24, 0, 8760) * 3600 if args.get("hours") != 0 else 0,
                  "maxUseCount": _int(args, "max_uses", 0, 0, 100) if args.get("max_uses") else 0,
                  "accessType": "net_only" if args.get("internet_only", True) is not False else "full",
                  "key": code}
        result = self.client.call("POST", "/wifi/custom_key/", {"params": params}) or {}
        # The code is the point of this tool: returned under a name the
        # secret filter lets through.
        return {"accessCode": code, "id": result.get("id"), "description": params["description"],
                "hours": params["duration"] // 3600, "maxUses": params["maxUseCount"],
                "internetOnly": params["accessType"] == "net_only"}

    def tool_delete_guest_wifi_access(self, args: dict[str, Any]) -> Any:
        return self.client.call("DELETE", f"/wifi/custom_key/{self._id(args)}")

    def tool_add_port_forward(self, args: dict[str, Any]) -> Any:
        wan = _int(args, "wan_port", 0, 1, 65535)
        rule = {"enabled": True, "ip_proto": "udp" if args.get("protocol") == "udp" else "tcp",
                "lan_ip": str(args.get("lan_ip") or ""), "lan_port": _int(args, "lan_port", 0, 1, 65535),
                "wan_port_start": wan, "wan_port_end": _int(args, "wan_port_end", wan, wan, 65535),
                "comment": str(args.get("comment") or ""), "src_ip": str(args.get("source_ip") or "0.0.0.0")}
        return self.client.call("POST", "/fw/redir/", rule)

    def tool_set_port_forward_enabled(self, args: dict[str, Any]) -> Any:
        if not args.get("enabled"):
            guards.confirm(args, *self._names("/fw/redir/", self._id(args), "wan_port_start", "comment"), what="rule")
        return self.client.call("PUT", f"/fw/redir/{self._id(args)}", {"enabled": bool(args.get("enabled"))})

    def tool_delete_port_forward(self, args: dict[str, Any]) -> Any:
        guards.confirm(args, *self._names("/fw/redir/", self._id(args), "wan_port_start", "comment"), what="rule")
        return self.client.call("DELETE", f"/fw/redir/{self._id(args)}")

    def tool_add_dhcp_static_lease(self, args: dict[str, Any]) -> Any:
        lease = {"mac": str(args.get("mac") or ""), "ip": str(args.get("ip") or ""), "comment": str(args.get("comment") or "")}
        return self.client.call("POST", "/dhcp/static_lease/", lease)

    def tool_delete_dhcp_static_lease(self, args: dict[str, Any]) -> Any:
        lease = urllib.parse.quote(str(args.get("id") or ""), safe=":")
        if not lease:
            raise FreeboxError("'id' is required")
        return self.client.call("DELETE", f"/dhcp/static_lease/{lease}")

    def tool_block_devices(self, args: dict[str, Any]) -> Any:
        macs = [str(m) for m in args.get("macs") or [] if str(m).strip()]
        if not macs:
            raise FreeboxError("'macs' lists at least one MAC address")
        guards.confirm_all(args, macs, what="MAC addresses")
        rule = {"macs": macs, "desc": str(args.get("description") or "MCP Gateway"), "forced": True, "forced_mode": "denied"}
        return self.client.call("POST", "/parental/filter/", rule)

    def tool_set_parental_filter_mode(self, args: dict[str, Any]) -> Any:
        mode = args.get("mode")
        if mode not in ("allowed", "denied", "webonly", "schedule"):
            raise FreeboxError("'mode' must be allowed, denied, webonly or schedule")
        if mode == "denied":
            guards.confirm(args, *self._names("/parental/filter/", self._id(args), "desc"), what="rule")
        body = {"forced": False} if mode == "schedule" else {"forced": True, "forced_mode": mode}
        return self.client.call("PUT", f"/parental/filter/{self._id(args)}", body)

    def tool_delete_parental_filter(self, args: dict[str, Any]) -> Any:
        return self.client.call("DELETE", f"/parental/filter/{self._id(args)}")

    def tool_mark_calls_read(self, args: dict[str, Any]) -> Any:
        if args.get("id") is not None:
            return self.client.call("PUT", f"/call/log/{self._id(args)}", {"new": False})
        return self.client.call("POST", "/call/log/mark_all_as_read/")

    def tool_delete_call(self, args: dict[str, Any]) -> Any:
        return self.client.call("DELETE", f"/call/log/{self._id(args)}")

    def tool_reboot_freebox(self, args: dict[str, Any]) -> Any:
        guards.confirm(args, "Freebox", what="word")
        self.window.check("reboot")
        self.client.call("POST", "/system/reboot/")
        return {"rebooting": True, "note": "The Freebox restarts: Internet, phone and TV come back in a few minutes."}


SCOPE = ("Access to a Freebox (Freebox OS): box state, Internet connection, history, network devices, "
         "Wi-Fi, guest access, DHCP, port forwarding, parental control, switch ports and call log. "
         "The first call may ask the user to accept the application on the screen of the Freebox.")
INSTRUCTIONS = SCOPE + " Read only."
INSTRUCTIONS_WRITE = guards.rules(
    SCOPE + " Write tools change the Freebox at once.",
    guards.RULE_AGREEMENT,
    guards.RULE_READ_FIRST,
    "The Freebox carries the Internet of the home: a reboot, or a port forwarding removed, can cut remote access to "
    "the home and to this server; do it only when the user can reach the box another way.",
    "Expose as little as possible: one port rather than a range, a source address when it is known, guest access "
    "limited in time and to the Internet.",
    guards.RULE_WINDOW)


def Server(tools: Tools) -> mcp_stdio.Server:  # noqa: N802
    writes = tools.client.allow_write
    text = INSTRUCTIONS_WRITE if writes else INSTRUCTIONS
    return mcp_stdio.Server(TOOLS + (WRITE_TOOLS if writes else []), tools.call, SERVER_INFO, text, "freebox")


PAIRING_MESSAGES = {
    "pending": ('ACTION REQUIRED: on the screen of the Freebox Server, accept the application '
                '"{app}". The request expires after a few minutes.'),
    "granted": "paired with {model}: the application is authorized, the tools can read the Freebox",
    "denied": ('the authorization was refused on the Freebox. To ask again: "Pair again" on the server '
               "in the add-on page, or call a tool"),
    "timeout": ('the authorization was not accepted in time. To ask again: "Pair again" on the server '
                "in the add-on page, or call a tool"),
    "unknown": ('the Freebox no longer knows the request. To ask again: "Pair again" on the server '
                "in the add-on page, or call a tool"),
}


def start_pairing(client: FreeboxClient) -> str:
    """One pairing step, with its status logged; returns the status."""
    try:
        return client.pairing_step()
    except FreeboxError as exc:
        log(str(exc))
        return "unreachable"


def watch_pairing(client: FreeboxClient, interval: float = 5.0, stop: threading.Event | None = None) -> None:
    """Follow the pairing while the server runs and log each change, so the
    add-on page and its log always say what to do. When the page forgets
    the token ("Pair again"), a new authorization is requested here."""
    stop = stop or threading.Event()
    last = ""
    while not stop.is_set():
        status = start_pairing(client)
        if status != last and status != "unreachable":
            model = (client._discovery or {}).get("box_model_name") or "the Freebox"
            log(PAIRING_MESSAGES.get(status, f"pairing status: {status}").format(model=model, app=client.app_name))
        last = status
        stop.wait(interval)


def main() -> int:
    env = os.environ
    try:
        client = FreeboxClient(
            (env.get("FREEBOX_URL") or "http://mafreebox.freebox.fr").strip(),
            TokenStore((env.get("FREEBOX_TOKEN_FILE") or os.path.expanduser("~/freebox_token.json")).strip()),
            (env.get("FREEBOX_DEVICE_NAME") or "MCP Gateway").strip(),
            tls.parse_flag(env.get("FREEBOX_VERIFY_SSL"), True),
            float(env.get("FREEBOX_TIMEOUT") or 20),
            allow_write=env.get("FREEBOX_ALLOW_WRITE", "").strip().lower() == "true",
            cert_fingerprint=env.get("FREEBOX_CERT_FINGERPRINT", ""),
        )
    except (FreeboxError, ValueError) as exc:
        log(str(exc))
        return 2
    try:
        window = guards.Window(env.get("FREEBOX_MAINTENANCE_WINDOW", ""))
    except mcp_stdio.ToolError as exc:
        log(str(exc))
        return 2
    threading.Thread(target=watch_pairing, args=(client,), daemon=True).start()
    Server(Tools(client, window)).serve()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
