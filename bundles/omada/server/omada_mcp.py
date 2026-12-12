#!/usr/bin/env python3
"""Read-only MCP server (stdio) for TP-Link Omada SDN controllers.

Talks to the official Omada Open API with an application created in the
controller (Settings > Platform Integration > Open API, "Client" mode). It
only reads: there is no tool that changes the network, and no tool that
calls an arbitrary endpoint, so the exposed surface is exactly the list in
TOOLS below.

Standard library only, like the rest of the add-on.

Environment:
  OMADA_URL            Interface access address shown on the Open API page,
                       e.g. https://192.168.0.2:8043 (required)
  OMADA_CLIENT_ID      Client ID of the Open API application (required)
  OMADA_CLIENT_SECRET  Client secret of the Open API application (required)
  OMADA_ID             Omada ID (omadacId); read from the controller if empty
  OMADA_SITE           Default site (name or id); optional when the
                       controller has a single site
  OMADA_VERIFY_SSL     "true" to check the controller certificate
  OMADA_TIMEOUT        HTTP timeout in seconds (default 30)
"""

from __future__ import annotations

import json
import os
import re
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

import mcp_stdio
from mcp_stdio import compact, read_only, schema as _schema, scrub

SERVER_INFO = {"name": "omada", "version": "1.0.0"}
PAGE_SIZE = 100
MAX_ITEMS = 1000
# Error codes of an expired or invalid access token: authenticate again.
AUTH_ERRORS = {-44106, -44111, -44112, -44113, -44114, -44116}
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([-:]?[0-9A-Fa-f]{2}){5}$")
SITE_CACHE_SECONDS = 300


class OmadaError(mcp_stdio.ToolError):
    """An error to report to the assistant as a failed tool call."""


def log(message: str) -> None:
    mcp_stdio.log("omada", message)


def normalize_mac(value: Any) -> str:
    """Return a MAC address in the Omada form AA-BB-CC-DD-EE-FF."""
    text = str(value or "").strip()
    if not MAC_RE.match(text):
        raise OmadaError(f"invalid MAC address: {text!r} (expected AA-BB-CC-DD-EE-FF)")
    digits = re.sub(r"[-:]", "", text).upper()
    return "-".join(digits[i:i + 2] for i in range(0, 12, 2))


class OmadaClient:
    """Minimal Open API client: client credentials token, GET requests only."""

    def __init__(self, url: str, client_id: str, client_secret: str, omada_id: str = "",
                 verify_ssl: bool = False, timeout: float = 30.0,
                 opener: Callable[..., Any] | None = None) -> None:
        if not re.match(r"^https?://", url):
            raise OmadaError("OMADA_URL must start with http:// or https://")
        self.base = url.rstrip("/")
        self.client_id = client_id
        self.client_secret = client_secret
        self.omada_id = omada_id.strip()
        self.timeout = timeout
        self.context = ssl.create_default_context()
        if not verify_ssl:
            self.context.check_hostname = False
            self.context.verify_mode = ssl.CERT_NONE
        self._open = opener or urllib.request.urlopen
        self._token = ""
        self._token_expires = 0.0
        self._lock = threading.Lock()
        self._sites: list[dict[str, Any]] = []
        self._sites_at = 0.0

    # -------------------------------------------------------------- transport

    def _http(self, method: str, path: str, query: dict[str, Any] | None = None,
              body: Any = None, token: str | None = None) -> Any:
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None})
        data = json.dumps(body).encode() if body is not None else None
        headers = {"Accept": "application/json"}
        if data is not None:
            headers["Content-Type"] = "application/json"
        if token:
            headers["Authorization"] = f"AccessToken={token}"
        request = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with self._open(request, timeout=self.timeout, context=self.context) as response:
                raw = response.read()
        except urllib.error.HTTPError as exc:
            raw = exc.read()
            if not raw:
                raise OmadaError(f"controller answered HTTP {exc.code} for {path}") from None
        except (urllib.error.URLError, OSError) as exc:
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
        omada_id = self._ensure_omada_id()
        full = f"/openapi/{version}/{urllib.parse.quote(omada_id, safe='')}{path}"
        for attempt in range(2):
            answer = self._http("GET", full, query, token=self._get_token(force=attempt > 0))
            code = answer.get("errorCode")
            if code in AUTH_ERRORS and attempt == 0:
                continue
            if code != 0:
                raise OmadaError(f"{path}: {answer.get('msg') or 'error'} ({code})")
            return answer.get("result")
        raise OmadaError(f"{path}: access token refused")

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
     "description": "Recent events of a site (connections, disconnections, configuration changes...).",
     "inputSchema": _schema({"site": SITE_ARG,
                             "hours": {"type": "integer", "minimum": 1, "maximum": 720, "description": "How far back, default 24"},
                             "search": {"type": "string", "description": "Text to search for"},
                             "limit": LIMIT_ARG})},
    {"name": "list_alerts", "title": "List alerts",
     "description": "Recent alerts of a site (device offline, attacks, failures...).",
     "inputSchema": _schema({"site": SITE_ARG,
                             "hours": {"type": "integer", "minimum": 1, "maximum": 720, "description": "How far back, default 24"},
                             "limit": LIMIT_ARG})},
]
read_only(TOOLS)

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


def _matches(client: dict[str, Any], needle: str) -> bool:
    fields = ("name", "hostName", "mac", "ip", "ssid", "apName", "switchName")
    return any(needle in str(client.get(f) or "").lower() for f in fields)


class Tools:
    def __init__(self, client: OmadaClient, default_site: str = "") -> None:
        self.client = client
        self.default_site = default_site

    def _site(self, args: dict[str, Any]) -> str:
        return urllib.parse.quote(self.client.site_id(args.get("site"), self.default_site), safe="")

    def _devices(self, site: str) -> list[dict[str, Any]]:
        return self.client.get_all(f"/sites/{site}/devices")

    def call(self, name: str, args: dict[str, Any]) -> Any:
        handler = getattr(self, "tool_" + name, None)
        if handler is None or name not in {t["name"] for t in TOOLS}:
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
        for key, path in (("overview", "/dashboard/overview-diagram"), ("wifi", "/dashboard/wifi-summary")):
            try:
                out[key] = self.client.get(f"/sites/{site}{path}")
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

    def _logs(self, args: dict[str, Any], kind: str) -> Any:
        end = int(time.time() * 1000)
        start = end - _hours(args) * 3600 * 1000
        query: dict[str, Any] = {"filters.startTime": start, "filters.endTime": end}
        if args.get("search"):
            query["searchKey"] = str(args["search"])
        return self.client.get_all(f"/sites/{self._site(args)}/logs/{kind}", query, _limit(args, 100))

    def tool_list_events(self, args: dict[str, Any]) -> Any:
        return self._logs(args, "events")

    def tool_list_alerts(self, args: dict[str, Any]) -> Any:
        return self._logs({k: v for k, v in args.items() if k != "search"}, "alerts")


def normalize_mac_safe(value: Any) -> str:
    try:
        return normalize_mac(value)
    except OmadaError:
        return ""


# ------------------------------------------------------------------- protocol

INSTRUCTIONS = ("Read-only access to a TP-Link Omada network: sites, devices, "
                "clients, WAN, Wi-Fi networks, events and alerts.")


def Server(tools: Tools) -> mcp_stdio.Server:  # noqa: N802 (kept as a factory for the tests)
    return mcp_stdio.Server(TOOLS, tools.call, SERVER_INFO, INSTRUCTIONS, "omada")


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
            env.get("OMADA_ID", ""), env.get("OMADA_VERIFY_SSL", "").strip().lower() == "true", timeout,
        )
    except (OmadaError, ValueError) as exc:
        log(str(exc))
        return 2
    log(f"ready, controller {client.base} (read-only)")
    Server(Tools(client, env.get("OMADA_SITE", "").strip())).serve()
    return 0


if __name__ == "__main__":
    sys.exit(main())
