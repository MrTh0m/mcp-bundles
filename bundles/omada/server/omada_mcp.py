#!/usr/bin/env python3
"""MCP server (stdio) for TP-Link Omada SDN controllers.

Talks to the official Omada Open API with an application created in the
controller (Settings > Platform Integration > Open API, "Client" mode).

Read only by default: the tools of TOOLS only send GET requests. With
OMADA_ALLOW_WRITE=true the tools of WRITE_TOOLS are added: block, reconnect
or rename clients, reboot or locate devices, switch ports and PoE, SSIDs,
LEDs, firmware. Every tool calls fixed Open API paths: there is no tool that
calls an arbitrary endpoint. Without OMADA_ALLOW_WRITE the client refuses
every method other than GET, whatever the tool. The role
of the Open API application on the controller is the other limit: give it a
Viewer role for reading only.

Standard library only, like the rest of the add-on.

Environment:
  OMADA_URL            Interface access address shown on the Open API page,
                       e.g. https://192.168.0.2:8043 (required)
  OMADA_CLIENT_ID      Client ID of the Open API application (required)
  OMADA_CLIENT_SECRET  Client secret of the Open API application (required)
  OMADA_ID             Omada ID (omadacId); read from the controller if empty
  OMADA_SITE           Default site (name or id); optional when the
                       controller has a single site
  OMADA_VERIFY_SSL     "false" to accept any controller certificate (default: checked)
  OMADA_CERT_FINGERPRINT  SHA-256 fingerprint of the certificate to trust (pinning)
  OMADA_ALLOW_WRITE    "true" to add the tools that change the network
  OMADA_MAINTENANCE_WINDOW  hours when firmware upgrades and reboots may start,
                       e.g. "01:00-06:00" or "01:00-06:00 Europe/Paris" (empty: any time)
  OMADA_TIMEOUT        HTTP timeout in seconds (default 30)
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zipfile
from typing import Any, Callable

import guards
import mcp_stdio
import tls
from mcp_stdio import compact, read_only, schema as _schema, scrub

SERVER_INFO = {"name": "omada", "version": "3.4.1"}
PAGE_SIZE = 100
MAX_ITEMS = 1000
# Logs: how many lines a call may read at most (pages of PAGE_SIZE).
SCAN_DEFAULT, SCAN_MAX = 5000, 20000
# Error codes of an expired or invalid access token: authenticate again.
AUTH_ERRORS = {-44106, -44111, -44112, -44113, -44114, -44116}
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([-:]?[0-9A-Fa-f]{2}){5}$")
SITE_CACHE_SECONDS = 300
# Manual firmware: where it may come from, how big, how long uploads may take.
FIRMWARE_HOSTS = ("tp-link.com", "omadanetworks.com", "tplinkcloud.com")
FIRMWARE_MAX_BYTES = 200 * 1024 * 1024
UPLOAD_TIMEOUT = 600
BACKUP_MAX_AGE_HOURS = 24
BACKUP_POLLS, BACKUP_PAUSE = 60, 3.0
# After its task ends, how long a manually upgraded device may take to come back with the new version.
MANUAL_SETTLE_MINUTES = 15


class OmadaError(mcp_stdio.ToolError):
    """An error to report to the assistant as a failed tool call."""


def log(message: str) -> None:
    mcp_stdio.log("omada", message)


def describe_http_error(answer: dict[str, Any]) -> str:
    """An HTTP error the controller answered in JSON (Spring: status, error, message)."""
    status, error = answer.get("status"), answer.get("error") or answer.get("message")
    if status or error:
        text = f"HTTP {status} {error or ''}".strip()
        if status == 404:
            text += " (this controller version may not have this operation)"
        return text
    return "unexpected answer of the controller: " + json.dumps(answer, ensure_ascii=False)[:200]


def normalize_mac(value: Any) -> str:
    """Return a MAC address in the Omada form AA-BB-CC-DD-EE-FF."""
    text = str(value or "").strip()
    if not MAC_RE.match(text):
        raise OmadaError(f"invalid MAC address: {text!r} (expected AA-BB-CC-DD-EE-FF)")
    digits = re.sub(r"[-:]", "", text).upper()
    return "-".join(digits[i:i + 2] for i in range(0, 12, 2))


class OmadaClient:
    """Minimal Open API client: client credentials token; methods other than
    GET only when allow_write is set."""

    def __init__(self, url: str, client_id: str, client_secret: str, omada_id: str = "",
                 verify_ssl: bool = True, timeout: float = 30.0,
                 opener: Callable[..., Any] | None = None, allow_write: bool = False, cert_fingerprint: str = "") -> None:
        self.allow_write = allow_write
        if not re.match(r"^https?://", url):
            raise OmadaError("OMADA_URL must start with http:// or https://")
        self.base = url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.omada_id = omada_id.strip()
        self.timeout = timeout
        self.context, self._open = tls.client(self.base, verify_ssl, cert_fingerprint, opener)
        self._token = ""
        self._token_expires = 0.0
        self._lock = threading.Lock()
        self._sites: list[dict[str, Any]] = []
        self._sites_at = 0.0

    # -------------------------------------------------------------- transport

    def _http(self, method: str, path: str, query: dict[str, Any] | None = None,
              body: Any = None, token: str | None = None, raw: bytes | None = None,
              content_type: str = "", timeout: float | None = None) -> Any:
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        data = raw if raw is not None else (json.dumps(body).encode() if body is not None else None)
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = content_type or "application/json"
        if token:
            headers["Authorization"] = f"AccessToken={token}"
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._open(request, timeout=timeout or self.timeout, context=self.context) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            if not raw:
                raise OmadaError(f"controller answered HTTP {exc.code} for {path}") from None
        except (urllib.error.URLError, OSError) as exc:
            certificate = tls.explain(exc, self.base, "Certificate fingerprint")
            if certificate:
                raise OmadaError(certificate) from None
            reason = getattr(exc, "reason", exc)
            raise OmadaError(f"cannot reach the controller at {self.base}: {reason}") from None
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise OmadaError(f"the controller did not answer JSON for {path}") from None

    # ------------------------------------------------------------------ auth

    def controller_info(self) -> dict[str, Any]:
        """Public endpoint, no token: controller version and Omada ID."""
        answer = self._http("GET", "/api/info")
        if answer.get("errorCode", 0) != 0:
            raise OmadaError(f"/api/info: {answer.get('msg') or answer.get('errorCode')}")
        return answer.get("result") or {}

    def _ensure_omada_id(self) -> str:
        if not self.omada_id:
            self.omada_id = str(self.controller_info().get("omadacId") or "")
            if not self.omada_id:
                raise OmadaError("the controller did not give its Omada ID: fill it in the server settings")
        return self.omada_id

    def _authenticate(self) -> str:
        omada_id = self._ensure_omada_id()
        answer = self._http(
            "POST", "/openapi/authorize/token", {"grant_type": "client_credentials"},
            {"omadacId": omada_id, "client_id": self.client_id, "client_secret": self.client_secret},
        )
        if answer.get("errorCode") != 0:
            raise OmadaError(
                f"Open API authentication refused ({answer.get('errorCode')}): {answer.get('msg')}. "
                "Check the client ID, the client secret and the Omada ID."
            )
        result = answer.get("result") or {}
        self._token = str(result.get("accessToken") or "")
        if not self._token:
            raise OmadaError("the controller gave no access token")
        expires_in = float(result.get("expiresIn") or 3600)
        self._token_expires = time.monotonic() + max(expires_in - 60, 30)
        return self._token

    def _get_token(self, force: bool = False) -> str:
        with self._lock:
            if force or not self._token or time.monotonic() >= self._token_expires:
                return self._authenticate()
            return self._token

    def get(self, path: str, query: dict[str, Any] | None = None, version: str = "v1") -> Any:
        """GET an Open API path relative to /openapi/<version>/<omadacId>."""
        return self.request("GET", path, query, version=version)

    def request(self, method: str, path: str, query: dict[str, Any] | None = None,
                body: Any = None, version: str = "v1", changes_nothing: bool = False,
                raw: bytes | None = None, content_type: str = "", timeout: float | None = None) -> Any:
        """Call an Open API path relative to /openapi/<version>/<omadacId>.
        changes_nothing: a POST that only asks the controller something (a
        firmware check), allowed on a read-only server."""
        method = method.upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise OmadaError(f"unsupported method {method}")
        if method != "GET" and not self.allow_write and not changes_nothing:
            raise OmadaError(f"refused: {method} {path} (read-only server: allow changes in its settings)")
        if version not in ("v1", "v2", "v3"):
            raise OmadaError(f"unsupported Open API version {version!r}")
        if not path.startswith("/") or ".." in path or "?" in path or "#" in path:
            raise OmadaError(f"invalid path {path!r}: give a path like /sites/<siteId>/devices, query in 'query'")
        omada_id = self._ensure_omada_id()
        full = f"/openapi/{version}/{urllib.parse.quote(omada_id, safe='')}{path}"
        for attempt in range(2):
            answer = self._http(method, full, query, body, token=self._get_token(force=attempt > 0),
                                raw=raw, content_type=content_type, timeout=timeout)
            code = answer.get("errorCode")
            if code in AUTH_ERRORS and attempt == 0:
                continue
            if code is None:  # not an Open API answer: an HTTP error of the controller
                raise OmadaError(f"{path}: {describe_http_error(answer)}")
            if code != 0:
                raise OmadaError(f"{path}: {answer.get('msg') or 'error'} ({code})")
            return answer.get("result")
        raise OmadaError(f"{path}: access token refused")

    def upload(self, path: str, filename: str, data: bytes) -> Any:
        """POST a file as multipart/form-data (field 'file'); a change."""
        boundary = "----omada-mcp-" + hashlib.sha256(data[:4096] + filename.encode()).hexdigest()[:24]
        safe_name = re.sub(r'[^A-Za-z0-9._ ()\[\]-]', "_", filename)
        head = (f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"{safe_name}\"\r\n"
                "Content-Type: application/octet-stream\r\n\r\n").encode()
        body = head + data + f"\r\n--{boundary}--\r\n".encode()
        return self.request("POST", path, raw=body, content_type=f"multipart/form-data; boundary={boundary}",
                            timeout=max(self.timeout, UPLOAD_TIMEOUT))

    def pages(self, path: str, query: dict[str, Any] | None = None):
        """Every item of a paginated list, page after page, read lazily."""
        page = 1
        while True:
            result = self.get(path, {**(query or {}), "page": page, "pageSize": PAGE_SIZE})
            if isinstance(result, list):  # some versions return a plain list
                yield from result
                return
            data = (result or {}).get("data") or []
            yield from data
            total = (result or {}).get("totalRows")
            if not data or (total is not None and page * PAGE_SIZE >= int(total)):
                return
            page += 1

    def get_all(self, path: str, query: dict[str, Any] | None = None, limit: int = MAX_ITEMS) -> list[Any]:
        """Read every page of a paginated list, up to limit items."""
        items: list[Any] = []
        page = 1
        while len(items) < limit:
            result = self.get(path, {**(query or {}), "page": page, "pageSize": PAGE_SIZE})
            if isinstance(result, list):  # some versions return a plain list
                items.extend(result)
                break
            data = (result or {}).get("data") or []
            items.extend(data)
            total = (result or {}).get("totalRows")
            if not data or (total is not None and len(items) >= int(total)):
                break
            page += 1
        return items[:limit]

    # ----------------------------------------------------------------- sites

    def sites(self, refresh: bool = False) -> list[dict[str, Any]]:
        if refresh or not self._sites or time.monotonic() - self._sites_at > SITE_CACHE_SECONDS:
            self._sites = self.get_all("/sites")
            self._sites_at = time.monotonic()
        return self._sites

    def site_id(self, wanted: Any, default: str = "") -> str:
        """Resolve a site given by id or name (case insensitive)."""
        key = str(wanted or default or "").strip()
        sites = self.sites()
        if not key:
            if len(sites) == 1:
                return str(sites[0].get("siteId"))
            names = ", ".join(str(s.get("name")) for s in sites)
            raise OmadaError(f"several sites, give the 'site' argument: {names}")
        for site in sites:
            if key == str(site.get("siteId")) or key.lower() == str(site.get("name", "")).lower():
                return str(site.get("siteId"))
        names = ", ".join(str(s.get("name")) for s in sites)
        raise OmadaError(f"unknown site {key!r}; sites: {names}")


# ---------------------------------------------------------------------- tools

SITE_ARG = {"type": "string", "description": "Site name or id. Optional when the controller has one site or a default site is set."}
MAC_ARG = {"type": "string", "description": "MAC address, e.g. AA-BB-CC-DD-EE-FF"}
MODULE_ARG = {"type": "string", "enum": ["System", "Device", "Client"], "description": "Only this kind of event"}
LOG_ARGS = {
    "site": SITE_ARG,
    "hours": {"type": "integer", "minimum": 1, "maximum": 720, "description": "How far back, default 24"},
    "module": MODULE_ARG,
    "search": {"type": ["array", "string"], "items": {"type": "string"},
               "description": "Keep only the lines holding all these texts (client, device, IP...)"},
    "exclude": {"type": ["array", "string"], "items": {"type": "string"},
                "description": "Skip the lines holding any of these texts, e.g. [\"DHCP\"]"},
    "max_scan": {"type": "integer", "minimum": PAGE_SIZE, "maximum": SCAN_MAX,
                 "description": f"Most lines read from the controller, newest first (default {SCAN_DEFAULT})"},
}
RESOLVED_ARG = {"type": "boolean", "description": "Only resolved (true) or unresolved (false) alerts"}
RARE_ARG = {"type": "integer", "minimum": 0, "maximum": 100,
            "description": "Kinds seen this many times or fewer are given in full (default 5)"}
LIMIT_ARG = {"type": "integer", "minimum": 1, "maximum": MAX_ITEMS, "description": "Maximum number of items (default 200)"}


TOOLS = [
    {"name": "get_controller_info", "title": "Controller info",
     "description": "Omada controller version, type and Omada ID, with the list of its sites.",
     "inputSchema": _schema()},
    {"name": "list_sites", "title": "List sites",
     "description": "Sites managed by the Omada controller.",
     "inputSchema": _schema()},
    {"name": "get_site_overview", "title": "Site overview",
     "description": "Dashboard overview of a site: device and client counts, health, Wi-Fi summary.",
     "inputSchema": _schema({"site": SITE_ARG})},
    {"name": "list_devices", "title": "List devices",
     "description": "Omada devices of a site (gateway, switches, access points) with status, model, IP, firmware and load.",
     "inputSchema": _schema({"site": SITE_ARG,
                             "type": {"type": "string", "enum": ["ap", "switch", "gateway"], "description": "Only this kind of device"},
                             "limit": LIMIT_ARG})},
    {"name": "get_device", "title": "Device details",
     "description": "Details of one Omada device (access point, switch or gateway) by MAC address.",
     "inputSchema": _schema({"site": SITE_ARG, "mac": MAC_ARG}, ["mac"])},
    {"name": "list_clients", "title": "List clients",
     "description": "Clients connected to a site, wired or wireless, with IP, SSID, access point or switch port, signal and traffic.",
     "inputSchema": _schema({"site": SITE_ARG,
                             "connection": {"type": "string", "enum": ["all", "wireless", "wired"], "description": "Default all"},
                             "search": {"type": "string", "description": "Filter on name, hostname, MAC or IP"},
                             "limit": LIMIT_ARG})},
    {"name": "get_client", "title": "Client details",
     "description": "Details of one client by MAC address.",
     "inputSchema": _schema({"site": SITE_ARG, "mac": MAC_ARG}, ["mac"])},
    {"name": "get_wan_status", "title": "WAN status",
     "description": "Internet (WAN) ports of the site gateway: link, IP, speed, latency.",
     "inputSchema": _schema({"site": SITE_ARG})},
    {"name": "list_wifi_networks", "title": "List Wi-Fi networks",
     "description": "WLAN groups of a site and their SSIDs (band, security, VLAN, enabled). Passwords are never returned.",
     "inputSchema": _schema({"site": SITE_ARG})},
    {"name": "list_events", "title": "List events",
     "description": ("Events of a site (connections, disconnections, configuration changes...), newest first, with "
                     "their type. Busy networks log many DHCP lines: use exclude (e.g. [\"DHCP\"]) to skip them, "
                     "or summarize_events for an overview of a long period. 'coverage' says how far back the "
                     "lines read go."),
     "inputSchema": _schema({**LOG_ARGS, "limit": LIMIT_ARG})},
    {"name": "summarize_events", "title": "Summarize events",
     "description": ("Overview of the events of a period: how many of each kind (type, or the text with addresses "
                     "and numbers taken out), with first and last time and an example, most frequent first; the "
                     "lines of the rare kinds (rare_max or fewer, e.g. a device disconnection, a configuration "
                     "change, a WAN change) are given in full. Start a monitoring check here."),
     "inputSchema": _schema({**LOG_ARGS, "rare_max": RARE_ARG})},
    {"name": "list_alerts", "title": "List alerts",
     "description": "Alerts of a site (device offline, attacks, failures...), newest first, with their type.",
     "inputSchema": _schema({**LOG_ARGS, "resolved": RESOLVED_ARG, "limit": LIMIT_ARG})},
    {"name": "summarize_alerts", "title": "Summarize alerts",
     "description": "Overview of the alerts of a period, by kind, with the rare ones in full (see summarize_events).",
     "inputSchema": _schema({**LOG_ARGS, "resolved": RESOLVED_ARG, "rare_max": RARE_ARG})},
    {"name": "list_port_profiles", "title": "List switch port profiles",
     "description": "Switch port profiles (LAN profiles) of a site, with their id, for set_switch_port.",
     "inputSchema": _schema({"site": SITE_ARG})},
]
read_only(TOOLS)

FIRMWARE_TOOLS = [
    {"name": "firmware_status", "title": "Firmware status",
     "description": ("Firmware of every device of a site: current version, latest version the controller offers, "
                     "whether an upgrade is waiting, its release notes, the device status, and the upgrade in "
                     "progress or the plan being applied, if any. Read this before any upgrade."),
     "inputSchema": _schema({"site": SITE_ARG,
                             "notes": {"type": "boolean", "description": "Include the release notes (default true)"}})},
    {"name": "check_firmware_updates", "title": "Check for firmware updates",
     "description": ("Ask the controller to look for new firmware for every device of the site (it changes no "
                     "device), wait for the answer and give the devices with an update."),
     "inputSchema": _schema({"site": SITE_ARG})},
    {"name": "plan_upgrades", "title": "Plan firmware upgrades",
     "description": ("Prepare the firmware upgrades of a site, without changing anything: the devices with an update, "
                     "one at a time, access points first, then switches, the gateway last; for each step the "
                     "version, the release notes, what it cuts and for how long, and the 'confirm' value it will "
                     "ask for. Show the plan to the user before applying it with apply_upgrade_plan."),
     "inputSchema": _schema({"site": SITE_ARG,
                             "devices": {"type": "array", "items": {"type": "string"},
                                         "description": "Only these devices (names or MAC addresses); default all"}})},
    {"name": "list_controller_backups", "title": "List controller backups",
     "description": ("Backups of the controller kept on the controller itself, newest first, with their time and size. "
                     "Read this before a manual firmware upgrade: apply_manual_upgrade needs one younger than "
                     f"{BACKUP_MAX_AGE_HOURS} hours."),
     "inputSchema": _schema()},
]
read_only(FIRMWARE_TOOLS)
TOOLS += FIRMWARE_TOOLS


def _write(tool: dict[str, Any], destructive: bool, idempotent: bool = False) -> dict[str, Any]:
    tool["annotations"] = {"title": tool["title"], "readOnlyHint": False, "destructiveHint": destructive,
                           "idempotentHint": idempotent, "openWorldHint": False}
    return tool


CLIENT_ARGS = {"site": SITE_ARG, "mac": MAC_ARG}
CONFIRM_ARG = guards.CONFIRM_ARG
WRITE_TOOLS = [
    _write({"name": "block_client", "title": "Block a client",
            "description": "Block a client: it can no longer connect to the network until it is unblocked.",
            "inputSchema": _schema(CLIENT_ARGS, ["mac"])}, destructive=True, idempotent=True),
    _write({"name": "unblock_client", "title": "Unblock a client",
            "description": "Unblock a client blocked before.",
            "inputSchema": _schema(CLIENT_ARGS, ["mac"])}, destructive=False, idempotent=True),
    _write({"name": "reconnect_client", "title": "Reconnect a client",
            "description": "Disconnect a wireless client so that it connects again (useful when it is stuck on a far access point).",
            "inputSchema": _schema(CLIENT_ARGS, ["mac"])}, destructive=False),
    _write({"name": "rename_client", "title": "Rename a client",
            "description": "Set the name the controller shows for a client.",
            "inputSchema": _schema({**CLIENT_ARGS, "name": {"type": "string", "minLength": 1, "maxLength": 128}},
                                   ["mac", "name"])}, destructive=False, idempotent=True),
    _write({"name": "set_client_rate_limit", "title": "Limit a client's bandwidth",
            "description": ("Limit the download and upload rate of a client, in Mbit/s (1 to 1024), or remove its "
                            "limit (both values 0 or absent)."),
            "inputSchema": _schema({**CLIENT_ARGS,
                                    "download_mbps": {"type": "integer", "minimum": 0, "maximum": 1024,
                                                      "description": "0 or absent: no limit"},
                                    "upload_mbps": {"type": "integer", "minimum": 0, "maximum": 1024,
                                                    "description": "0 or absent: no limit"}},
                                   ["mac"])}, destructive=False, idempotent=True),
    _write({"name": "reboot_device", "title": "Reboot a device",
            "description": ("Reboot an Omada device. EFFECT: its clients lose the network for a few minutes; the "
                            "gateway cuts the internet access of the whole site, and remote access with it. "
                            "BEFORE: tell the user what it cuts and get their agreement; 'confirm' must repeat the "
                            "device name or MAC address. Refused outside the maintenance window, if one is set."),
            "inputSchema": _schema({"site": SITE_ARG, "mac": MAC_ARG, "confirm": CONFIRM_ARG}, ["mac", "confirm"])},
           destructive=True),
    _write({"name": "locate_device", "title": "Locate a device",
            "description": "Make the LED of a device blink to find it, or stop it.",
            "inputSchema": _schema({"site": SITE_ARG, "mac": MAC_ARG,
                                    "enable": {"type": "boolean", "description": "Default true"}}, ["mac"])},
           destructive=False, idempotent=True),
    _write({"name": "upgrade_device_firmware", "title": "Upgrade one device's firmware",
            "description": ("Start the online firmware upgrade of one device. Prefer plan_upgrades and "
                            "apply_upgrade_plan, which keep the right order. EFFECT: the device reboots, its clients "
                            "lose the network for 3 to 10 minutes; the gateway cuts the internet. RULES, enforced: "
                            "one upgrade at a time, the gateway only when no other device of the site waits for an "
                            "upgrade, only in the maintenance window if one is set, 'confirm' repeating the device "
                            "name or MAC address. AFTER: follow it with firmware_status."),
            "inputSchema": _schema({"site": SITE_ARG, "mac": MAC_ARG, "confirm": CONFIRM_ARG}, ["mac", "confirm"])},
           destructive=True),
    _write({"name": "apply_upgrade_plan", "title": "Apply the next step of an upgrade plan",
            "description": ("Start the NEXT step of a plan made by plan_upgrades, and only that one: one device at a time. "
                            "Call it again for the next step once firmware_status shows the previous upgrade finished and "
                            "the device back online; until then it refuses. A failed step stops the plan. 'confirm' must "
                            "repeat the device name of the step, as given in the plan. Refused outside the maintenance "
                            "window, if one is set."),
            "inputSchema": _schema({"plan_id": {"type": "string"}, "confirm": CONFIRM_ARG}, ["plan_id", "confirm"])},
           destructive=True),
    _write({"name": "backup_controller", "title": "Back up the controller",
            "description": guards.describe(
                "Make a backup of the whole controller configuration (sites, devices, users), kept on the controller.",
                effect="no cut; the controller is busy for up to a few minutes.",
                before="nothing to agree: do it before any manual firmware upgrade or risky change.",
                after="the answer gives the new file; list_controller_backups lists them all."),
            "inputSchema": _schema({"retain_users": {"type": "boolean",
                                                     "description": "Keep the controller users in the backup (default true)"}})},
           destructive=False),
    _write({"name": "download_firmware", "title": "Download a firmware from TP-Link",
            "description": guards.describe(
                "Download a device firmware from the TP-Link site into this server (nothing is sent to the "
                "controller or a device), for plan_manual_upgrade.",
                before=("take the link of the firmware file from the official download page of the exact model "
                        "and hardware version (Omada download center), and read its release note: minimum "
                        "version to upgrade from, controller version, whether it is irreversible."),
                rules=(f"https only, from a host of {', '.join(FIRMWARE_HOSTS)}; at most "
                       f"{FIRMWARE_MAX_BYTES // (1024 * 1024)} MB; a .zip is opened and its firmware file taken "
                       "('file' chooses when it holds several)."),
                after="the answer gives firmware_id, the file, its size, SHA-256 and the version read in its name."),
            "inputSchema": _schema({"url": {"type": "string", "description": "https link of the .zip or .bin file"},
                                    "file": {"type": "string", "description": "Name of the firmware file in the .zip, when it holds several"}},
                                   ["url"])}, destructive=False, idempotent=True),
    {"name": "plan_manual_upgrade", "title": "Plan a manual firmware upgrade",
     "description": guards.describe(
         "Check that a downloaded firmware fits a device and prepare its manual upgrade, changing nothing.",
         before=("give the values of the firmware's release note: its version, the minimum version to upgrade from "
                 "('none' if it gives none), the controller version it is adapted to or recommends, and whether it "
                 "is irreversible."),
         rules=("refused when the file is for another model or hardware version, when the version in its name "
                "differs from 'version', when it is not newer than the device's firmware, when the device is below "
                "the minimum version (install the intermediate version first, with its own plan), or when the "
                "controller is older than 'controller_version'."),
         after="show the plan to the user, then apply_manual_upgrade with its plan_id and 'confirm'."),
     "inputSchema": _schema({"site": SITE_ARG,
                             "device": {"type": "string", "description": "Device name or MAC address"},
                             "firmware_id": {"type": "string", "description": "Given by download_firmware"},
                             "version": {"type": "string", "description": "Firmware version, as in the release note, e.g. 5.1.2 Build 20250709"},
                             "min_version": {"type": "string", "description": "Minimum firmware version for update, from the release note, or 'none'"},
                             "controller_version": {"type": "string", "description": "Controller version the firmware is adapted to or recommends, from the release note, e.g. 5.7 (empty if it says none)"},
                             "irreversible": {"type": "boolean", "description": "The release note says the upgrade cannot be undone"}},
                            ["device", "firmware_id", "version", "min_version"]),
     "annotations": {"title": "Plan a manual firmware upgrade", "readOnlyHint": True, "destructiveHint": False,
                     "idempotentHint": True, "openWorldHint": False}},
    _write({"name": "apply_manual_upgrade", "title": "Apply a manual firmware upgrade",
            "description": guards.describe(
                "Send the firmware of a plan made by plan_manual_upgrade to the controller and start the upgrade "
                "of its device.",
                effect=("the device installs the firmware and reboots; its clients lose the network for 3 to 10 "
                        "minutes (the gateway: the internet of the whole site). Often irreversible."),
                before="show the plan, get the user's agreement; 'confirm' repeats the device name.",
                rules=(f"a controller backup younger than {BACKUP_MAX_AGE_HOURS} hours (backup_controller); one "
                       "upgrade at a time; the device connected and still on the version of the plan; the gateway "
                       "only when no other device waits for an upgrade; only in the maintenance window if one is "
                       "set; a plan is applied once."),
                after="read firmware_status until lastUpgrade is done (the device back with the new version)."),
            "inputSchema": _schema({"plan_id": {"type": "string"}, "confirm": CONFIRM_ARG}, ["plan_id", "confirm"])},
           destructive=True),
    _write({"name": "set_site_leds", "title": "Device LEDs",
            "description": "Turn the LEDs of the devices of a site on or off (site setting).",
            "inputSchema": _schema({"site": SITE_ARG, "enable": {"type": "boolean"}}, ["enable"])},
           destructive=False, idempotent=True),
    _write({"name": "set_ssid_enabled", "title": "Turn a Wi-Fi network on or off",
            "description": "Enable or disable an SSID of a site, by its name or id (see list_wifi_networks).",
            "inputSchema": _schema({"site": SITE_ARG, "ssid": {"type": "string", "description": "SSID name or id"},
                                    "enable": {"type": "boolean"}}, ["ssid", "enable"])},
           destructive=True, idempotent=True),
    _write({"name": "set_switch_port", "title": "Change a switch port",
            "description": ("Change a port of an Omada switch: turn it on or off, turn its PoE on or off, rename it "
                            "or give it a port profile (see list_port_profiles). Only the given settings change."),
            "inputSchema": _schema({"site": SITE_ARG, "mac": {**MAC_ARG, "description": "MAC address of the switch"},
                                    "port": {"type": "integer", "minimum": 1},
                                    "enable": {"type": "boolean", "description": "Port on or off"},
                                    "poe": {"type": "boolean", "description": "PoE on (802.3at/af) or off"},
                                    "name": {"type": "string", "minLength": 1, "maxLength": 128},
                                    "profile_id": {"type": "string", "description": "Port profile id"}},
                                   ["mac", "port"])}, destructive=True, idempotent=True),
    _write({"name": "power_cycle_poe", "title": "Power cycle PoE ports",
            "description": "Cut and restore PoE power on ports of a switch, to restart what they power (camera, access point...).",
            "inputSchema": _schema({"site": SITE_ARG, "mac": {**MAC_ARG, "description": "MAC address of the switch"},
                                    "ports": {"type": "array", "items": {"type": "integer", "minimum": 1}, "minItems": 1}},
                                   ["mac", "ports"])}, destructive=True),
    _write({"name": "scan_rogue_aps", "title": "Scan for rogue access points",
            "description": "Start a scan of the access points around the site; results come in the controller and its events.",
            "inputSchema": _schema({"site": SITE_ARG})}, destructive=False),
]

_MAC = re.compile(r"\b[0-9A-Fa-f]{2}([-:][0-9A-Fa-f]{2}){5}\b")
_IP = re.compile(r"\b\d{1,3}(\.\d{1,3}){3}\b")
_NUM = re.compile(r"\d+")


STATUS = {0: "disconnected", 1: "connected", 2: "pending", 3: "heartbeat missed", 4: "isolated"}
# Upgrade order: what cuts the least first, the gateway (internet) last.
ORDER = {"ap": 0, "switch": 1, "gateway": 2}
IMPACT = {
    "ap": "its Wi-Fi clients move to another access point or lose Wi-Fi for 3 to 5 minutes",
    "switch": "the devices wired to it, and the access points it powers, lose the network for 3 to 10 minutes",
    "gateway": "the whole site loses the internet for 5 to 10 minutes, and remote access to this server with it",
}
PLAN_HOURS = 6
CHECK_POLLS, CHECK_PAUSE = 10, 3.0


Window = guards.Window


def _name(device: dict[str, Any]) -> str:
    return str(device.get("name") or device.get("mac") or "?")


def _check_confirm(args: dict[str, Any], device: dict[str, Any]) -> None:
    mac = normalize_mac_safe(device.get("mac"))
    guards.confirm(args, _name(device), mac, what="device name")


def _public(active: dict[str, Any]) -> dict[str, Any]:
    return {k: active[k] for k in ("name", "mac", "kind", "started") if k in active}


def _plan_over(plan: dict[str, Any]) -> bool:
    return time.time() - plan["created"] > PLAN_HOURS * 3600


def _public_plan(plan: dict[str, Any]) -> dict[str, Any]:
    return {"plan_id": plan["id"], "stopped": plan["stopped"],
            "steps": [{k: s[k] for k in ("step", "name", "kind", "to", "state")} for s in plan["steps"]]}


def log_entry(row: Any) -> Any:
    """A log line for the answer: its event type under 'type' (the Open API
    calls it 'key', which the secret filter would hide), and a readable time."""
    if not isinstance(row, dict):
        return row
    out = {k: v for k, v in row.items() if k != "key"}
    if row.get("key") is not None:
        out["type"] = row["key"]
    if isinstance(out.get("content"), str):
        out["content"] = out["content"].strip()
    if isinstance(row.get("time"), (int, float)):
        out["at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(row["time"] / 1000))
    return out


def log_kind(row: dict[str, Any]) -> str:
    """The kind of a log line: its event type, else its text with the
    addresses and numbers taken out, so that similar lines group together."""
    if row.get("key"):
        return str(row["key"])
    text = str(row.get("content") or row.get("msg") or "").strip()
    return _NUM.sub("#", _IP.sub("<ip>", _MAC.sub("<mac>", text)))[:160]


def _words(value: Any) -> list[str]:
    if value is None:
        return []
    items = value if isinstance(value, list) else [value]
    return [str(v).strip().lower() for v in items if str(v).strip()]


def _limit(args: dict[str, Any], default: int = 200) -> int:
    try:
        return max(1, min(int(args.get("limit") or default), MAX_ITEMS))
    except (TypeError, ValueError):
        raise OmadaError("'limit' must be a number") from None


def _hours(args: dict[str, Any]) -> int:
    try:
        return max(1, min(int(args.get("hours") or 24), 720))
    except (TypeError, ValueError):
        raise OmadaError("'hours' must be a number") from None


def _device_kind(device: dict[str, Any]) -> str:
    text = str(device.get("type") or "").lower()
    if "gateway" in text or "router" in text or text == "osg":
        return "gateway"
    if "switch" in text or text == "osw":
        return "switch"
    if text in ("ap", "eap") or "ap" in text:
        return "ap"
    return text


# ------------------------------------------------------------ manual firmware

def parse_version(text: Any) -> tuple[int, ...] | None:
    """A firmware version as numbers: '5.1.2 Build 20250709 Rel. 66838' ->
    (5, 1, 2, 20250709); the build date counts when present."""
    found = re.search(r"(?<![\d.])(\d+)\.(\d+)\.(\d+)(?![\d])", str(text or ""))
    if not found:
        return None
    build = re.search(r"(?<!\d)(20\d{6})(?!\d)", str(text)[found.end():])
    return tuple(int(n) for n in found.groups()) + ((int(build[1]),) if build else ())


def parse_dotted(text: Any) -> tuple[int, ...] | None:
    """A controller version: '5.15.24.19' -> (5, 15, 24, 19), '6.2' -> (6, 2)."""
    found = re.search(r"\d+(?:\.\d+)*", str(text or ""))
    return tuple(int(n) for n in found[0].split(".")) if found else None


def same_release(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    """Same x.y.z, and same build when both have one."""
    return a[:3] == b[:3] and (len(a) < 4 or len(b) < 4 or a[3] == b[3])


def older(a: tuple[int, ...], b: tuple[int, ...]) -> bool:
    """a is older than b; the build only counts when both have one."""
    if a[:3] != b[:3]:
        return a[:3] < b[:3]
    return len(a) > 3 and len(b) > 3 and a[3] < b[3]


def _alnum(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def model_key(model: Any) -> str:
    """'EAP115-Wall(EU) v1.0' -> 'eap115wall'."""
    return _alnum(re.split(r"[\s(]", str(model or "").strip(), maxsplit=1)[0])


def hardware_of(model: Any) -> str:
    """'EAP115-Wall(EU) v1.0' -> '1', 'ER605 v2.30' -> '2.30'."""
    found = re.search(r"\bv(\d+(?:\.\d+)?)\s*$", str(model or "").strip(), re.IGNORECASE)
    return re.sub(r"\.0$", "", found[1]) if found else ""


def file_hardware(*names: str) -> set[str]:
    """Hardware versions named in file names: '..._V1_...', '(UN)_V2.30_...'."""
    out = set()
    for name in names:
        for found in re.finditer(r"(?<![a-z0-9])v(\d+(?:\.\d+)?)(?=[_\s)\-]|$)", name.lower()):
            out.add(re.sub(r"\.0$", "", found[1]))
    return out


def _host_allowed(url: str) -> bool:
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    return parts.scheme == "https" and any(host == h or host.endswith("." + h) for h in FIRMWARE_HOSTS)


def _matches(client: dict[str, Any], needle: str) -> bool:
    fields = ("name", "hostName", "mac", "ip", "ssid", "apName", "switchName")
    return any(needle in str(client.get(f) or "").lower() for f in fields)


class Tools:
    def __init__(self, client: OmadaClient, default_site: str = "", window: "Window | None" = None) -> None:
        self.client = client
        self.default_site = default_site
        self.window = window or Window("")
        self.plans: dict[str, dict[str, Any]] = {}
        self.active: dict[str, Any] | None = None  # the upgrade started last: {site, mac, name, started}
        self.firmwares: dict[str, dict[str, Any]] = {}  # downloaded by download_firmware
        self.last_backup: float | None = None  # time of the last backup_controller that finished
        self.fetch: Callable[..., Any] = urllib.request.urlopen  # for download_firmware
        self._workdir: str | None = None

    def _site(self, args: dict[str, Any]) -> str:
        return urllib.parse.quote(self.client.site_id(args.get("site"), self.default_site), safe="")

    def _devices(self, site: str) -> list[dict[str, Any]]:
        return self.client.get_all(f"/sites/{site}/devices")

    def call(self, name: str, args: dict[str, Any]) -> Any:
        handler = getattr(self, "tool_" + name, None)
        if handler is None or name not in {t["name"] for t in available_tools(self.client)}:
            raise OmadaError(f"unknown tool {name!r}")
        return handler(args)

    def tool_get_controller_info(self, args: dict[str, Any]) -> Any:
        info = self.client.controller_info()
        sites = [{"siteId": s.get("siteId"), "name": s.get("name")} for s in self.client.sites(refresh=True)]
        return {"controller": info, "sites": sites}

    def tool_list_sites(self, args: dict[str, Any]) -> Any:
        return self.client.sites(refresh=True)

    def tool_get_site_overview(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        out: dict[str, Any] = {}
        now = int(time.time())
        for key, path, query in (("overview", "/dashboard/overview-diagram", None),
                                 ("wifi", "/dashboard/wifi-summary", {"start": now - 86400, "end": now})):
            try:
                out[key] = self.client.get(f"/sites/{site}{path}", query)
            except OmadaError as exc:
                out[key + "Error"] = str(exc)
        return out

    def tool_list_devices(self, args: dict[str, Any]) -> Any:
        devices = self._devices(self._site(args))
        if args.get("type"):
            devices = [d for d in devices if _device_kind(d) == args["type"]]
        return devices[:_limit(args)]

    def tool_get_device(self, args: dict[str, Any]) -> Any:
        mac = normalize_mac(args.get("mac"))
        site = self._site(args)
        found = next((d for d in self._devices(site) if normalize_mac_safe(d.get("mac")) == mac), None)
        if found is None:
            raise OmadaError(f"no device {mac} on this site")
        path = {"ap": "aps", "switch": "switches", "gateway": "gateways"}.get(_device_kind(found))
        result: dict[str, Any] = {"summary": found}
        if path:
            try:
                result["details"] = self.client.get(f"/sites/{site}/{path}/{mac}")
            except OmadaError as exc:
                result["detailsError"] = str(exc)
        return result

    def tool_list_clients(self, args: dict[str, Any]) -> Any:
        clients = self.client.get_all(f"/sites/{self._site(args)}/clients")
        connection = args.get("connection") or "all"
        if connection == "wireless":
            clients = [c for c in clients if c.get("wireless") is True]
        elif connection == "wired":
            clients = [c for c in clients if c.get("wireless") is False]
        needle = str(args.get("search") or "").strip().lower()
        if needle:
            clients = [c for c in clients if _matches(c, needle)]
        return clients[:_limit(args)]

    def tool_get_client(self, args: dict[str, Any]) -> Any:
        mac = normalize_mac(args.get("mac"))
        return self.client.get(f"/sites/{self._site(args)}/clients/{mac}")

    def tool_get_wan_status(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        gateways = [d for d in self._devices(site) if _device_kind(d) == "gateway"]
        if not gateways:
            raise OmadaError("no Omada gateway on this site")
        out = []
        for gateway in gateways:
            mac = normalize_mac(gateway.get("mac"))
            entry: dict[str, Any] = {"gateway": gateway.get("name") or mac, "mac": mac}
            try:
                entry["wan"] = self.client.get(f"/sites/{site}/gateways/{mac}/wan-status")
            except OmadaError as exc:
                entry["error"] = str(exc)
            out.append(entry)
        return out

    def tool_list_wifi_networks(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        wlans = self.client.get(f"/sites/{site}/wireless-network/wlans") or []
        if isinstance(wlans, dict):
            wlans = wlans.get("data") or []
        out = []
        for wlan in wlans:
            wlan_id = urllib.parse.quote(str(wlan.get("wlanId") or wlan.get("id") or ""), safe="")
            entry = {"wlan": wlan.get("name"), "wlanId": wlan.get("wlanId") or wlan.get("id")}
            try:
                entry["ssids"] = self.client.get_all(f"/sites/{site}/wireless-network/wlans/{wlan_id}/ssids")
            except OmadaError as exc:
                entry["error"] = str(exc)
            out.append(entry)
        return out

    def _scan(self, args: dict[str, Any], kind: str):
        """Read the log of the period newest first, keeping the lines that
        match search / exclude; yields (raw line, kept), stops at max_scan."""
        end = int(time.time() * 1000)
        start = end - _hours(args) * 3600 * 1000
        # Times in milliseconds; the Open API names them timeStart / timeEnd.
        query: dict[str, Any] = {"filters.timeStart": start, "filters.timeEnd": end}
        if args.get("module") in ("System", "Device", "Client"):
            query["filters.module"] = args["module"]
        if kind == "alerts" and isinstance(args.get("resolved"), bool):
            query["filters.resolved"] = "true" if args["resolved"] else "false"
        search, exclude = _words(args.get("search")), _words(args.get("exclude"))
        try:
            cap = max(PAGE_SIZE, min(int(args.get("max_scan") or SCAN_DEFAULT), SCAN_MAX))
        except (TypeError, ValueError):
            raise OmadaError("'max_scan' must be a number") from None
        # complete: every line of the period was read. It only becomes true
        # when the controller has no more lines, never when a limit stops us.
        self.scan_state = {"scanned": 0, "complete": False, "stopped": None, "oldest": None,
                           "from": start, "to": end, "excluded": 0, "notMatched": 0}
        for row in self.client.pages(f"/sites/{self._site(args)}/logs/{kind}", query):
            if self.scan_state["scanned"] >= cap:
                self.scan_state["stopped"] = "max_scan"
                return
            self.scan_state["scanned"] += 1
            if isinstance(row, dict) and isinstance(row.get("time"), (int, float)):
                self.scan_state["oldest"] = row["time"]
            text = json.dumps(row, ensure_ascii=False).lower()
            matched = all(w in text for w in search)
            dropped = matched and any(w in text for w in exclude)
            if not matched:
                self.scan_state["notMatched"] += 1
            elif dropped:
                self.scan_state["excluded"] += 1
            yield row, matched and not dropped
        self.scan_state["complete"] = True

    def _coverage(self, args: dict[str, Any]) -> dict[str, Any]:
        state = self.scan_state
        fmt = lambda ms: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ms / 1000))  # noqa: E731
        # from / to: the period asked; oldest: the oldest line read. complete
        # is true only when every line from 'from' to 'to' was read.
        out: dict[str, Any] = {"hours": _hours(args), "from": fmt(state["from"]), "to": fmt(state["to"]),
                               "scanned": state["scanned"], "complete": state["complete"]}
        if state["oldest"]:
            out["oldest"] = fmt(state["oldest"])
        if args.get("exclude"):
            out["excluded"] = state["excluded"]
        if args.get("search"):
            out["notMatched"] = state["notMatched"]
        if state["stopped"] == "limit":
            out["stopped"] = "limit"
            out["note"] = ("'limit' matching lines were found before reaching the start of the period: older "
                           "lines were not read. Raise limit, narrow with module / exclude / search, or use the "
                           "summary tool.")
        elif state["stopped"] == "max_scan":
            out["stopped"] = "max_scan"
            out["note"] = ("max_scan lines were read before reaching the start of the period: older lines were "
                           "not read. Raise max_scan, shorten hours, or narrow with module.")
        return out

    def _logs(self, args: dict[str, Any], kind: str) -> Any:
        limit = _limit(args, 100)
        entries = []
        scan = self._scan(args, kind)
        for row, kept in scan:
            if kept:
                entries.append(log_entry(row))
                if len(entries) >= limit:
                    # Full: the period is covered only if nothing else matches.
                    # The lines read to find out are not part of the answer:
                    # if one matches, the coverage is that of the last line given.
                    given = dict(self.scan_state)
                    for _row, more in scan:
                        if more:
                            self.scan_state.update(given, stopped="limit")
                            break
                    break
        return {"entries": entries, "coverage": self._coverage(args)}

    def _summary(self, args: dict[str, Any], kind: str) -> Any:
        try:
            rare_max = max(0, min(int(args.get("rare_max") if args.get("rare_max") is not None else 5), 100))
        except (TypeError, ValueError):
            raise OmadaError("'rare_max' must be a number") from None
        groups: dict[str, dict[str, Any]] = {}
        rows: dict[str, list[Any]] = {}
        for row, kept in self._scan(args, kind):
            if not kept or not isinstance(row, dict):
                continue
            key = log_kind(row)
            group = groups.get(key)
            if group is None:
                group = groups[key] = {"kind": key, "module": row.get("module"), "count": 0,
                                       "example": log_entry(row).get("content") or log_entry(row).get("msg")}
                rows[key] = []
            group["count"] += 1
            stamp = row.get("time")
            if isinstance(stamp, (int, float)):
                group["last"] = group.get("last") or stamp  # newest first
                group["first"] = stamp
            if len(rows[key]) <= rare_max:
                rows[key].append(log_entry(row))
        fmt = lambda ms: time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ms / 1000))  # noqa: E731
        ordered = sorted(groups.values(), key=lambda g: -g["count"])
        for group in ordered:
            for field in ("first", "last"):
                if field in group:
                    group[field] = fmt(group[field])
        rare = [entry for g in sorted(ordered, key=lambda g: g["count"]) if g["count"] <= rare_max
                for entry in rows[g["kind"]]][:200]
        return {"total": sum(g["count"] for g in ordered), "kinds": ordered, "rare": rare,
                "rare_max": rare_max, "coverage": self._coverage(args)}

    def tool_list_events(self, args: dict[str, Any]) -> Any:
        return self._logs(args, "events")

    def tool_list_alerts(self, args: dict[str, Any]) -> Any:
        return self._logs(args, "alerts")

    def tool_summarize_events(self, args: dict[str, Any]) -> Any:
        return self._summary(args, "events")

    def tool_summarize_alerts(self, args: dict[str, Any]) -> Any:
        return self._summary(args, "alerts")

    def tool_list_port_profiles(self, args: dict[str, Any]) -> Any:
        return self.client.get_all(f"/sites/{self._site(args)}/lan-profiles")

    # ---------------------------------------------------------------- writes

    def _done(self, action: str, result: Any) -> dict[str, Any]:
        out: dict[str, Any] = {"ok": True, "action": action}
        if result not in (None, {}, []):
            out["result"] = result
        return out

    def _client_path(self, args: dict[str, Any]) -> tuple[str, str]:
        mac = normalize_mac(args.get("mac"))
        return f"/sites/{self._site(args)}/clients/{mac}", mac

    def tool_block_client(self, args: dict[str, Any]) -> Any:
        path, mac = self._client_path(args)
        return self._done(f"client {mac} blocked", self.client.request("POST", path + "/block"))

    def tool_unblock_client(self, args: dict[str, Any]) -> Any:
        path, mac = self._client_path(args)
        return self._done(f"client {mac} unblocked", self.client.request("POST", path + "/unblock"))

    def tool_reconnect_client(self, args: dict[str, Any]) -> Any:
        path, mac = self._client_path(args)
        return self._done(f"client {mac} reconnected", self.client.request("POST", path + "/reconnect"))

    def tool_rename_client(self, args: dict[str, Any]) -> Any:
        path, mac = self._client_path(args)
        name = str(args.get("name") or "").strip()
        if not 1 <= len(name) <= 128:
            raise OmadaError("the name must have 1 to 128 characters")
        return self._done(f"client {mac} renamed {name!r}", self.client.request("PATCH", path + "/name", body={"name": name}))

    def tool_set_client_rate_limit(self, args: dict[str, Any]) -> Any:
        path, mac = self._client_path(args)
        down, up = int(args.get("download_mbps") or 0), int(args.get("upload_mbps") or 0)
        if not (0 <= down <= 1024 and 0 <= up <= 1024):
            raise OmadaError("rates go from 1 to 1024 Mbit/s (0: no limit)")
        # Unit 2 is Mbit/s; a disabled direction still needs a value in range.
        limit = {"downEnable": down > 0, "downLimit": down or 1, "downUnit": 2,
                 "upEnable": up > 0, "upLimit": up or 1, "upUnit": 2}
        result = self.client.request("PATCH", path + "/ratelimit", body={"mode": 0, "customRateLimit": limit})
        action = f"client {mac}: no rate limit" if not (down or up) else \
            f"client {mac} limited to {down or 'unlimited'} Mbit/s down, {up or 'unlimited'} Mbit/s up"
        return self._done(action, result)

    def _device_path(self, args: dict[str, Any]) -> tuple[str, str]:
        mac = normalize_mac(args.get("mac"))
        return f"/sites/{self._site(args)}/devices/{mac}", mac

    def tool_reboot_device(self, args: dict[str, Any]) -> Any:
        path, mac = self._device_path(args)
        device = self._device(self._site(args), mac)
        self.window.check("reboot")
        _check_confirm(args, device)
        return self._done(f"device {_name(device)} rebooting", self.client.request("POST", path + "/reboot"))

    def tool_locate_device(self, args: dict[str, Any]) -> Any:
        path, mac = self._device_path(args)
        enable = args.get("enable", True) is not False
        result = self.client.request("POST", path + "/locate", body={"locateEnable": enable})
        return self._done(f"device {mac}: locate {'on' if enable else 'off'}", result)

    def tool_upgrade_device_firmware(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        mac = normalize_mac(args.get("mac"))
        device = self._device(site, mac)
        _check_confirm(args, device)
        if _device_kind(device) == "gateway":
            waiting = [_name(d) for d in self._firmware(site) if d["upgrade"] and d["kind"] != "gateway"]
            if waiting:
                raise OmadaError("refused: upgrade the gateway last, it cuts the internet; these devices wait for "
                                 "an upgrade first: " + ", ".join(waiting))
        return self._start_upgrade(site, device)

    # ------------------------------------------------------------- firmware

    def _device(self, site: str, mac: str) -> dict[str, Any]:
        found = next((d for d in self._devices(site) if normalize_mac_safe(d.get("mac")) == mac), None)
        if found is None:
            raise OmadaError(f"no device {mac} on this site")
        return found

    def _firmware(self, site: str, notes: bool = True) -> list[dict[str, Any]]:
        """Each device with its current and latest firmware."""
        out = []
        for device in self._devices(site):
            mac = normalize_mac_safe(device.get("mac"))
            row: dict[str, Any] = {"name": _name(device), "mac": mac, "kind": _device_kind(device),
                                   "model": device.get("model"), "status": STATUS.get(device.get("status"), device.get("status")),
                                   "current": device.get("firmwareVersion")}
            try:
                info = self.client.get(f"/sites/{site}/devices/{mac}/latest-firmware-info") or {}
                row["current"] = info.get("curFwVer") or row["current"]
                row["latest"] = info.get("lastFwVer")
                if notes and info.get("fwReleaseLog") and info.get("lastFwVer") != info.get("curFwVer"):
                    row["notes"] = str(info["fwReleaseLog"]).strip()[:2000]
            except OmadaError as exc:
                row["latestError"] = str(exc)
            latest = row.get("latest")
            row["upgrade"] = bool(device.get("needUpgrade")) or bool(latest and latest != row["current"])
            out.append(row)
        return out

    def _progress(self) -> dict[str, Any] | None:
        """State of the upgrade started last: running, restarting, done, failed.
        Once done or failed, the end is kept, so it never turns back to unknown."""
        if not self.active:
            return None
        active = self.active
        if active.get("final"):
            return {**_public(active), **({"to": active["to"]} if active.get("to") else {}), **active["final"]}
        if active.get("task"):
            return self._manual_progress(active)
        device = next((d for d in self._devices(active["site"])
                       if normalize_mac_safe(d.get("mac")) == active["mac"]), {})
        try:
            result = self.client.get(f"/sites/{active['site']}/devices/{active['mac']}/online-upgrade-result") or {}
        except OmadaError as exc:
            # The controller may forget a finished upgrade: the device back with
            # another version than before says it is done.
            if (device.get("status") == 1 and active.get("from")
                    and device.get("firmwareVersion") not in (None, "", active["from"])):
                return {**_public(active), **self._finish(active, {"state": "done",
                                                                   "current": device.get("firmwareVersion")})}
            return {**_public(active), "state": "unknown", "error": str(exc)}
        if not result.get("finished"):
            return {**_public(active), "state": "running"}
        if not result.get("success"):
            return {**_public(active), **self._finish(active, {"state": "failed"})}
        if device.get("status") != 1:
            return {**_public(active), "state": "restarting"}  # upgraded, not back online yet
        return {**_public(active), **self._finish(active, {"state": "done",
                                                           "current": device.get("firmwareVersion")})}

    def _manual_progress(self, active: dict[str, Any]) -> dict[str, Any]:
        """State of a manual upgrade. The device decides: back online with the
        expected version is done, whatever the task says (the controller may
        drop a finished task). The task only tells a running upgrade apart."""
        out = {**_public(active), "to": active.get("to")}
        if active.get("final"):
            return {**out, **active["final"]}
        device = next((d for d in self._devices(active["site"])
                       if normalize_mac_safe(d.get("mac")) == active["mac"]), {})
        out["current"] = device.get("firmwareVersion")
        now = parse_version(device.get("firmwareVersion"))
        expected = tuple(active.get("expect") or ())
        if device.get("status") == 1 and now and expected and same_release(now, expected):
            return {**out, **self._finish(active, {"state": "done", "current": device.get("firmwareVersion")})}
        settled = time.time() - active.get("t0", 0) >= MANUAL_SETTLE_MINUTES * 60
        try:
            task = urllib.parse.quote(str(active["task"]), safe="")
            result = self.client.get(f"/sites/{active['site']}/multi-devices/manually-upgrade-tasks/{task}") or {}
        except OmadaError as exc:
            if not settled:
                return {**out, "state": "unknown", "error": str(exc)}
            # The task is gone and the device did not come back with the new version.
            result = {"finished": True}
        if not result.get("finished") and not settled:
            return {**out, "state": "running"}
        if not settled:
            return {**out, "state": "restarting"}
        error = ("the device did not come back with the new version" if device.get("status") == 1
                 else "the device is not back online")
        return {**out, **self._finish(active, {"state": "failed", "error": error,
                                                "current": device.get("firmwareVersion")})}

    def _finish(self, active: dict[str, Any], final: dict[str, Any]) -> dict[str, Any]:
        """Keep the end of an upgrade, and mark the step of its plan; a failure stops the plan."""
        active["final"] = final
        plan = self.plans.get(str(active.get("plan") or ""))
        if plan:
            for step in plan["steps"]:
                if step["mac"] == active["mac"] and step["state"] == "started":
                    step["state"] = final["state"]
                    if final["state"] == "failed" and not plan["stopped"]:
                        plan["stopped"] = f"the upgrade of {step['name']} failed"
        return final

    def _check_free(self) -> None:
        """One upgrade at a time."""
        progress = self._progress()
        if progress and progress["state"] in ("running", "restarting", "unknown"):
            raise OmadaError(f"refused: the upgrade of {progress['name']} is not finished ({progress['state']}); "
                             "one upgrade at a time: check firmware_status, then try again")

    def _start_upgrade(self, site: str, device: dict[str, Any]) -> dict[str, Any]:
        self.window.check("firmware upgrade")
        self._check_free()
        if device.get("status") != 1:
            raise OmadaError(f"refused: {_name(device)} is not connected")
        mac = normalize_mac_safe(device.get("mac"))
        self.client.request("POST", f"/sites/{site}/devices/{mac}/start-online-upgrade")
        self.active = {"site": site, "mac": mac, "name": _name(device), "kind": _device_kind(device),
                       "started": time.strftime("%Y-%m-%d %H:%M:%S"), "from": device.get("firmwareVersion")}
        return {"ok": True, "action": f"firmware upgrade of {_name(device)} started",
                "effect": IMPACT.get(_device_kind(device), IMPACT["switch"]),
                "next": "Wait a few minutes, then read firmware_status until this upgrade is done and the device is back online."}

    def tool_firmware_status(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        devices = self._firmware(site, args.get("notes", True) is not False)
        out: dict[str, Any] = {"devices": devices, "waiting": [d["name"] for d in devices if d["upgrade"]],
                               "maintenanceWindow": self.window.describe()}
        progress = self._progress()
        if progress:
            out["lastUpgrade"] = progress
        plans = [_public_plan(p) for p in self.plans.values() if p["site"] == site and not _plan_over(p)]
        if plans:
            out["plans"] = plans
        return out

    def tool_check_firmware_updates(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        task = self.client.request("POST", f"/sites/{site}/all-devices/start-check-latest-firmware",
                                   changes_nothing=True) or {}
        task_id = urllib.parse.quote(str(task.get("taskId") or ""), safe="")
        if not task_id:
            raise OmadaError("the controller gave no task for the check")
        result: dict[str, Any] = {}
        for _ in range(CHECK_POLLS):
            result = self.client.get(f"/sites/{site}/all-devices/check-latest-firmware-tasks/{task_id}") or {}
            if result.get("finished"):
                break
            time.sleep(CHECK_PAUSE)
        found = [m for key in ("apMacList", "switchMacList", "gatewayMacList") for m in result.get(key) or []]
        names = {normalize_mac_safe(d.get("mac")): _name(d) for d in self._devices(site)}
        return {"finished": bool(result.get("finished")),
                "withUpdate": [names.get(normalize_mac_safe(m), m) for m in found],
                "next": "plan_upgrades prepares the upgrades" if found else "no update"}

    def tool_plan_upgrades(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        wanted = [str(w).strip().lower() for w in args.get("devices") or [] if str(w).strip()]
        devices = [d for d in self._firmware(site) if d["upgrade"]]
        if wanted:
            devices = [d for d in devices if d["name"].lower() in wanted or d["mac"].lower() in wanted
                       or d["mac"].replace("-", ":").lower() in wanted]
        steps, skipped = [], []
        for d in sorted(devices, key=lambda d: (ORDER.get(d["kind"], 1), d["name"].lower())):
            if d["status"] != "connected":
                skipped.append({"name": d["name"], "reason": f"not connected ({d['status']})"})
                continue
            steps.append({"step": len(steps) + 1, "name": d["name"], "mac": d["mac"], "kind": d["kind"],
                          "model": d.get("model"), "from": d["current"], "to": d.get("latest"),
                          "effect": IMPACT.get(d["kind"], IMPACT["switch"]), "notes": d.get("notes"),
                          "confirm": d["name"], "state": "pending"})
        if not steps:
            return {"steps": [], "skipped": skipped, "note": "nothing to upgrade"}
        plan_id = f"plan-{int(time.time())}-{len(self.plans) + 1}"
        self.plans[plan_id] = {"id": plan_id, "site": site, "steps": steps, "created": time.time(), "stopped": None}
        if steps[-1]["kind"] == "gateway" and len(steps) > 1:
            last = " The gateway comes last: during its upgrade the internet, and remote access to this server, is cut."
        else:
            last = ""
        return {"plan_id": plan_id, "steps": steps, "skipped": skipped,
                "maintenanceWindow": self.window.describe(), "expires": f"in {PLAN_HOURS} hours",
                "next": ("Show this plan to the user. Once they agree, call apply_upgrade_plan with the plan_id and "
                         "the 'confirm' value of step 1; then one step at a time." + last)}

    def tool_apply_upgrade_plan(self, args: dict[str, Any]) -> Any:
        plan = self.plans.get(str(args.get("plan_id") or ""))
        if plan is None or _plan_over(plan):
            raise OmadaError("unknown or expired plan: make a new one with plan_upgrades")
        if plan.get("manual"):
            raise OmadaError("this is a manual upgrade plan: apply it with apply_manual_upgrade")
        progress = self._progress()  # also marks the step that just ended
        if plan["stopped"]:
            raise OmadaError(f"stopped: {plan['stopped']}. Check the device before anything else, "
                             "then make a new plan with plan_upgrades.")
        running = next((s for s in plan["steps"] if s["state"] == "started"), None)
        if running:
            state = progress["state"] if progress and progress["mac"] == running["mac"] else "unknown"
            raise OmadaError(f"refused: step {running['step']} ({running['name']}) is not finished ({state}); "
                             "read firmware_status and try again in a few minutes")
        step = next((s for s in plan["steps"] if s["state"] == "pending"), None)
        if step is None:
            return {"plan_id": plan["id"], "done": True, "steps": plan["steps"], "next": "all steps done: check firmware_status"}
        guards.confirm(args, step["name"], step["mac"], what=f"device of step {step['step']}")
        device = self._device(plan["site"], step["mac"])
        result = self._start_upgrade(plan["site"], device)
        self.active["plan"] = plan["id"]
        step["state"] = "started"
        remaining = [s["name"] for s in plan["steps"] if s["state"] == "pending"]
        return {**result, "plan_id": plan["id"], "step": step["step"], "remaining": remaining or "none, last step"}


    # ------------------------------------------------- backup, manual firmware

    def _backups(self) -> list[dict[str, Any]]:
        result = self.client.get("/maintenance/backup/files") or {}
        files = result.get("fileList") if isinstance(result, dict) else result
        rows = []
        for f in files or []:
            row = dict(f)
            if isinstance(f.get("backupTime"), (int, float)):
                row["at"] = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(f["backupTime"] / 1000))
            rows.append(row)
        return sorted(rows, key=lambda r: r.get("backupTime") or 0, reverse=True)

    def tool_list_controller_backups(self, args: dict[str, Any]) -> Any:
        return {"entries": self._backups()}

    def tool_backup_controller(self, args: dict[str, Any]) -> Any:
        started = time.time()
        retain = args.get("retain_users", True) is not False
        self.client.request("POST", "/maintenance/backup/self-server", body={"retainUser": retain})
        status = None
        for _ in range(BACKUP_POLLS):
            status = (self.client.get("/maintenance/backup/result") or {}).get("status")
            if status == 0:
                break
            time.sleep(BACKUP_PAUSE)
        if status != 0:
            raise OmadaError("the backup is still running after "
                             f"{int(BACKUP_POLLS * BACKUP_PAUSE)} s: read list_controller_backups in a moment")
        self.last_backup = time.time()
        out: dict[str, Any] = {"ok": True, "action": "controller backed up"}
        try:
            files = self._backups()
            new = [f for f in files if (f.get("backupTime") or 0) >= (started - 60) * 1000]
            out["file"] = (new or files[:1] or [None])[0]
        except OmadaError as exc:
            out["listError"] = str(exc)
        return out

    def _recent_backup(self) -> bool:
        if self.last_backup and time.time() - self.last_backup < BACKUP_MAX_AGE_HOURS * 3600:
            return True
        try:
            newest = next(iter(self._backups()), None)
        except OmadaError:
            return False
        stamp = (newest or {}).get("backupTime") or 0
        return time.time() * 1000 - stamp < BACKUP_MAX_AGE_HOURS * 3600 * 1000

    def _dir(self) -> str:
        if not self._workdir:
            self._workdir = tempfile.mkdtemp(prefix="omada-fw-")
        return self._workdir

    def tool_download_firmware(self, args: dict[str, Any]) -> Any:
        url = str(args.get("url") or "").strip()
        if not _host_allowed(url):
            raise guards.Refused(f"firmware only by https from {', '.join(FIRMWARE_HOSTS)} (the TP-Link sites): "
                                 "take the link from the official download page of the model")
        # Spaces and brackets are common in TP-Link links.
        parts = urllib.parse.urlsplit(url)
        url = urllib.parse.urlunsplit(parts._replace(path=urllib.parse.quote(urllib.parse.unquote(parts.path),
                                                                              safe="/()[]-_.~")))
        request = urllib.request.Request(url, headers={"User-Agent": "omada-mcp"})
        try:
            with self.fetch(request, timeout=max(self.client.timeout, 120)) as response:
                final = response.geturl() if hasattr(response, "geturl") else url
                if not _host_allowed(final):
                    raise guards.Refused(f"the link leads outside the TP-Link sites ({urllib.parse.urlsplit(final).hostname})")
                data = response.read(FIRMWARE_MAX_BYTES + 1)
        except (urllib.error.URLError, OSError) as exc:
            raise OmadaError(f"cannot download {url}: {getattr(exc, 'reason', exc)}") from None
        if len(data) > FIRMWARE_MAX_BYTES:
            raise guards.Refused(f"file larger than {FIRMWARE_MAX_BYTES // (1024 * 1024)} MB")
        source = urllib.parse.unquote(urllib.parse.urlsplit(url).path.rsplit("/", 1)[-1])
        files: list[str] = []
        name, payload = source, data
        if zipfile.is_zipfile(io.BytesIO(data)):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                files = [i.filename for i in archive.infolist() if not i.is_dir()]
                wanted = str(args.get("file") or "").strip()
                candidates = [f for f in files if f.lower().endswith(".bin")]
                if wanted:
                    candidates = [f for f in files if f == wanted or f.rsplit("/", 1)[-1] == wanted]
                if len(candidates) != 1:
                    raise OmadaError(("no firmware file (.bin) in the archive" if not candidates else
                                      "several firmware files: choose one with 'file'") + "; it holds: " + ", ".join(files))
                name = candidates[0]
                payload = archive.read(name)
        elif not source.lower().endswith(".bin"):
            raise OmadaError(f"not a .zip nor a .bin file: {source}")
        digest = hashlib.sha256(payload).hexdigest()
        firmware_id = "fw-" + digest[:12]
        path = os.path.join(self._dir(), firmware_id + ".bin")
        with open(path, "wb") as handle:
            handle.write(payload)
        label = name.rsplit("/", 1)[-1]
        version = parse_version(label) or parse_version(source)
        self.firmwares[firmware_id] = {"id": firmware_id, "path": path, "file": label, "source": source,
                                       "url": url, "size": len(payload), "sha256": digest, "version": version,
                                       "downloaded": time.time()}
        return {"firmware_id": firmware_id, "file": label, "from": source, "size": len(payload), "sha256": digest,
                "versionInName": ".".join(str(n) for n in version[:3]) + (f" Build {version[3]}" if version and len(version) > 3 else "")
                if version else None, "archive": files or None,
                "next": "plan_manual_upgrade with this firmware_id and the values of the release note"}

    def _find_device(self, site: str, wanted: Any) -> dict[str, Any]:
        key = str(wanted or "").strip()
        if not key:
            raise OmadaError("give the device name or MAC address")
        mac = normalize_mac_safe(key)
        for device in self._devices(site):
            if (mac and normalize_mac_safe(device.get("mac")) == mac) or key.lower() == _name(device).lower():
                return device
        raise OmadaError(f"no device {key!r} on this site")

    def tool_plan_manual_upgrade(self, args: dict[str, Any]) -> Any:
        site = self._site(args)
        device = self._find_device(site, args.get("device"))
        firmware = self.firmwares.get(str(args.get("firmware_id") or ""))
        if firmware is None or not os.path.exists(firmware["path"]):
            raise OmadaError("unknown firmware_id: download the firmware again with download_firmware")
        name, model = _name(device), str(device.get("model") or device.get("showModel") or "")
        names = f"{firmware['source']} {firmware['file']}"
        key = model_key(model)
        if not key or key not in _alnum(names):
            raise guards.Refused(f"this file ({firmware['file']}) is not for {model or 'this model'}: "
                                 "take the firmware of the exact model")
        hardware, in_file = hardware_of(model), file_hardware(firmware["source"], firmware["file"])
        if hardware and in_file and hardware not in in_file:
            raise guards.Refused(f"this file is for hardware V{'/V'.join(sorted(in_file))}, the device is "
                                 f"{model}: take the firmware of its hardware version")
        target = parse_version(args.get("version"))
        if not target:
            raise OmadaError("give 'version' as in the release note, e.g. 5.1.2 Build 20250709")
        if firmware["version"] and not same_release(firmware["version"], target):
            raise guards.Refused(f"the file name says {'.'.join(map(str, firmware['version'][:3]))}, not "
                                 f"{args.get('version')}: check the file and the release note")
        current = parse_version(device.get("firmwareVersion"))
        if not current:
            raise OmadaError(f"cannot read the firmware version of {name} ({device.get('firmwareVersion')!r})")
        if not older(current, target):
            raise guards.Refused(f"{name} already runs {device.get('firmwareVersion')}, not older than "
                                 f"{args.get('version')}: no downgrade")
        minimum_text = str(args.get("min_version") or "").strip()
        if not minimum_text:
            raise OmadaError("give 'min_version' from the release note, or 'none' if it gives none")
        if minimum_text.lower() not in ("none", "no", "n/a", "-"):
            minimum = parse_version(minimum_text)
            if not minimum:
                raise OmadaError(f"cannot read min_version {minimum_text!r}")
            if older(current, minimum):
                raise guards.Refused(f"{name} runs {device.get('firmwareVersion')}, below the minimum "
                                     f"{minimum_text} of this firmware: install a version at least {minimum_text} "
                                     "first, with its own plan, then this one")
        controller_text = str(args.get("controller_version") or "").strip()
        controller_now = str(self.client.controller_info().get("controllerVer") or "")
        if controller_text:
            wanted_ctl, have_ctl = parse_dotted(controller_text), parse_dotted(controller_now)
            if wanted_ctl and have_ctl and have_ctl < wanted_ctl:
                raise guards.Refused(f"this firmware is adapted to controller {controller_text}; this controller "
                                     f"is {controller_now}: upgrade the controller first, or choose a firmware "
                                     "adapted to it")
        if device.get("status") != 1:
            raise guards.Refused(f"{name} is not connected")
        kind = _device_kind(device)
        effect = IMPACT.get(kind, IMPACT["switch"])
        if args.get("irreversible"):
            effect += "; the upgrade cannot be undone"
        plan_id = f"manual-{int(time.time())}-{len(self.plans) + 1}"
        step = {"step": 1, "name": name, "mac": normalize_mac_safe(device.get("mac")), "kind": kind, "model": model,
                "from": device.get("firmwareVersion"), "to": args.get("version"), "expect": list(target),
                "current": list(current), "effect": effect, "confirm": name, "state": "pending"}
        self.plans[plan_id] = {"id": plan_id, "site": site, "steps": [step], "created": time.time(), "stopped": None,
                               "manual": True, "firmware": firmware["id"]}
        backup = "a backup younger than 24 hours exists" if self._recent_backup() else \
            "no controller backup younger than 24 hours: run backup_controller first"
        return {"plan_id": plan_id, "steps": [step],
                "firmware": {k: firmware[k] for k in ("file", "size", "sha256", "source")},
                "controller": controller_now, "backup": backup,
                "maintenanceWindow": self.window.describe(), "expires": f"in {PLAN_HOURS} hours",
                "next": ("Show this plan to the user. Once they agree, call apply_manual_upgrade with the plan_id "
                         f"and confirm={name!r}.")}

    def tool_apply_manual_upgrade(self, args: dict[str, Any]) -> Any:
        plan = self.plans.get(str(args.get("plan_id") or ""))
        if plan is None or _plan_over(plan):
            raise OmadaError("unknown or expired plan: make a new one with plan_manual_upgrade")
        if not plan.get("manual"):
            raise OmadaError("this plan is for online upgrades: apply it with apply_upgrade_plan")
        step = plan["steps"][0]
        if step["state"] != "pending":
            raise guards.Refused(f"this plan was already applied ({step['state']}): follow it with firmware_status")
        guards.confirm(args, step["name"], step["mac"], what="device name")
        self.window.check("firmware upgrade")
        self._check_free()
        if not self._recent_backup():
            raise guards.Refused(f"no controller backup younger than {BACKUP_MAX_AGE_HOURS} hours: "
                                 "run backup_controller first")
        firmware = self.firmwares.get(plan["firmware"])
        if firmware is None or not os.path.exists(firmware["path"]):
            raise OmadaError("the firmware of this plan is gone: download it again and make a new plan")
        site = plan["site"]
        device = self._device(site, step["mac"])
        if device.get("status") != 1:
            raise guards.Refused(f"{step['name']} is not connected")
        if parse_version(device.get("firmwareVersion")) != tuple(step["current"]):
            raise guards.Refused(f"{step['name']} now runs {device.get('firmwareVersion')}, not the version of the "
                                 "plan: make a new plan")
        if step["kind"] == "gateway":
            waiting = [_name(d) for d in self._firmware(site, notes=False) if d["upgrade"] and d["kind"] != "gateway"]
            if waiting:
                raise guards.Refused("upgrade the gateway last, it cuts the internet; these devices wait for an "
                                     "upgrade first: " + ", ".join(waiting))
        with open(firmware["path"], "rb") as handle:
            data = handle.read()
        if hashlib.sha256(data).hexdigest() != firmware["sha256"]:
            raise OmadaError("the firmware file changed since its download: download it again")
        uploaded = self.client.upload(f"/sites/{site}/devices/upgrade-file", firmware["file"], data) or {}
        file_id = uploaded.get("fileId") or uploaded.get("id")
        if not file_id:
            raise OmadaError("the controller gave no id for the uploaded firmware")
        task = self.client.request("POST", f"/sites/{site}/multi-devices/start-manually-upgrade",
                                   body={"fileId": file_id, "macs": [step["mac"]]}) or {}
        task_id = task.get("taskId")
        if not task_id:
            raise OmadaError("the controller gave no task for the upgrade")
        step["state"] = "started"
        self.active = {"site": site, "mac": step["mac"], "name": step["name"], "kind": step["kind"],
                       "started": time.strftime("%Y-%m-%d %H:%M:%S"), "t0": time.time(), "task": task_id,
                       "expect": step["expect"], "to": step["to"], "plan": plan["id"]}
        return {"ok": True, "action": f"manual firmware upgrade of {step['name']} to {step['to']} started",
                "effect": step["effect"],
                "next": "Wait a few minutes, then read firmware_status until lastUpgrade is done."}

    def tool_set_site_leds(self, args: dict[str, Any]) -> Any:
        if not isinstance(args.get("enable"), bool):
            raise OmadaError("'enable' must be true or false")
        site = self._site(args)
        result = self.client.request("PUT", f"/sites/{site}/led", body={"enable": args["enable"]})
        return self._done(f"LEDs {'on' if args['enable'] else 'off'}", result)

    def tool_set_ssid_enabled(self, args: dict[str, Any]) -> Any:
        if not isinstance(args.get("enable"), bool):
            raise OmadaError("'enable' must be true or false")
        wanted = str(args.get("ssid") or "").strip()
        if not wanted:
            raise OmadaError("give the SSID name or id")
        found = []
        for wlan in self.tool_list_wifi_networks(args):
            for ssid in wlan.get("ssids") or []:
                ids = {str(ssid.get("ssidId") or ssid.get("id") or "")}
                if wanted in ids or wanted.lower() == str(ssid.get("name") or "").lower():
                    found.append(ssid)
        if not found:
            raise OmadaError(f"no SSID {wanted!r} on this site (see list_wifi_networks)")
        if len(found) > 1:
            raise OmadaError(f"several SSIDs named {wanted!r} (one per WLAN group): give its id")
        ssid_id = urllib.parse.quote(str(found[0].get("ssidId") or found[0].get("id")), safe="")
        result = self.client.request("PATCH", f"/sites/{self._site(args)}/wireless-network/ssids/{ssid_id}/enable",
                                     body={"ssidEnable": args["enable"]})
        return self._done(f"SSID {found[0].get('name')} {'enabled' if args['enable'] else 'disabled'}", result)

    def _switch(self, args: dict[str, Any]) -> tuple[str, str]:
        mac = normalize_mac(args.get("mac"))
        return f"/sites/{self._site(args)}/switches/{mac}", mac

    def tool_set_switch_port(self, args: dict[str, Any]) -> Any:
        path, mac = self._switch(args)
        port = int(args.get("port") or 0)
        if port < 1:
            raise OmadaError("give the port number")
        changes = []
        if "name" in args:
            changes.append(("name", {"name": str(args["name"]).strip()}))
        if "profile_id" in args:
            changes.append(("profile", {"profileId": str(args["profile_id"])}))
        if "poe" in args:
            changes.append(("poe-mode", {"poeMode": 1 if args["poe"] else 0}))
        if "enable" in args:
            changes.append(("status", {"status": 1 if args["enable"] else 0}))
        if not changes:
            raise OmadaError("nothing to change: give enable, poe, name or profile_id")
        done = []
        for kind, body in changes:
            try:
                self.client.request("PUT", f"{path}/ports/{port}/{kind}", body=body)
            except OmadaError as exc:
                raise OmadaError(f"port {port} of {mac}: {kind} not changed: {exc}"
                                 + (f" (already changed: {', '.join(done)})" if done else "")) from None
            done.append(kind)
        return self._done(f"port {port} of switch {mac}: {', '.join(done)} changed", None)

    def tool_power_cycle_poe(self, args: dict[str, Any]) -> Any:
        path, mac = self._switch(args)
        ports = [int(p) for p in args.get("ports") or [] if int(p) >= 1]
        if not ports:
            raise OmadaError("give the ports to power cycle")
        result = self.client.request("POST", f"{path}/multi-ports/poe-recovery", body={"ports": ports})
        return self._done(f"PoE power cycled on ports {ports} of switch {mac}", result)

    def tool_scan_rogue_aps(self, args: dict[str, Any]) -> Any:
        return self._done("rogue access point scan started",
                          self.client.request("POST", f"/sites/{self._site(args)}/cmd/rogueaps/scan"))



def available_tools(client: OmadaClient) -> list[dict[str, Any]]:
    return TOOLS + (WRITE_TOOLS if client.allow_write else [])


def normalize_mac_safe(value: Any) -> str:
    try:
        return normalize_mac(value)
    except OmadaError:
        return ""


# ------------------------------------------------------------------- protocol

INSTRUCTIONS = ("Read-only access to a TP-Link Omada network: sites, devices, clients, WAN, Wi-Fi networks, "
                "events and alerts, and the firmware of the devices (firmware_status, check_firmware_updates, "
                "plan_upgrades: they change no device).")
INSTRUCTIONS_WRITE = (
    "Access to a TP-Link Omada network: sites, devices, clients, WAN, Wi-Fi networks, events and alerts, and "
    "changes: block or reconnect clients, reboot devices, switch ports and PoE, SSIDs, LEDs, firmware. Changes "
    "apply at once to the live network. Rules: (1) before a change that cuts access (reboot, firmware, port, PoE, "
    "SSID, block), say what it cuts and for how long, and get the user's agreement; the tools that cut most ask "
    "for 'confirm', the device name, repeated after that agreement. (2) Firmware: read firmware_status and the "
    "release notes, make a plan with plan_upgrades, show it, then apply_upgrade_plan one step at a time, checking "
    "firmware_status between steps; access points first, switches next, the gateway last. Stop at the first "
    "failure. (3) The gateway cuts the internet, and remote access to this server: do it only when the user can "
    "reach the site another way. (4) Respect the maintenance window; do not ask the user to widen it to go faster. "
    "(5) A firmware the controller does not offer: back up the controller (backup_controller), take the file from "
    "the official TP-Link download page of the exact model and hardware version (download_firmware), read its "
    "release note (minimum version, controller version, irreversible), make the plan with plan_manual_upgrade, "
    "show it, then apply_manual_upgrade; when the device is below the minimum version, install the intermediate "
    "version first, each with its own plan, checking firmware_status in between.")


def Server(tools: Tools) -> mcp_stdio.Server:  # noqa: N802 (kept as a factory for the tests)
    text = INSTRUCTIONS_WRITE if tools.client.allow_write else INSTRUCTIONS
    return mcp_stdio.Server(available_tools(tools.client), tools.call, SERVER_INFO, text, "omada")


def main() -> int:
    env = os.environ
    missing = [k for k in ("OMADA_URL", "OMADA_CLIENT_ID", "OMADA_CLIENT_SECRET") if not env.get(k, "").strip()]
    if missing:
        log("missing settings: " + ", ".join(missing))
        return 2
    try:
        timeout = float(env.get("OMADA_TIMEOUT") or 30)
        client = OmadaClient(
            env["OMADA_URL"].strip(), env["OMADA_CLIENT_ID"].strip(), env["OMADA_CLIENT_SECRET"].strip(),
            env.get("OMADA_ID", ""), tls.parse_flag(env.get("OMADA_VERIFY_SSL"), True), timeout,
            allow_write=env.get("OMADA_ALLOW_WRITE", "").strip().lower() == "true",
            cert_fingerprint=env.get("OMADA_CERT_FINGERPRINT", ""),
        )
    except (OmadaError, ValueError) as exc:
        log(str(exc))
        return 2
    try:
        window = Window(env.get("OMADA_MAINTENANCE_WINDOW", ""))
    except mcp_stdio.ToolError as exc:
        log(str(exc))
        return 2
    log(f"ready, controller {client.base} ({'read and write' if client.allow_write else 'read-only'}), "
        f"maintenance window: {window.describe()}")
    Server(Tools(client, env.get("OMADA_SITE", "").strip(), window)).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
