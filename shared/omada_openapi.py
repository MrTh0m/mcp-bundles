"""Omada Open API client and the generic MCP server of the generated Omada
bundles (omada-network...).

A bundle ships a tools.json written by scripts/gen_omada.py from the Open
API description: one tool per operation, with its method, path, parameters
and kind (read or write). This module turns it into MCP tools and calls the
controller. Writes exist only when OMADA_ALLOW_WRITE is "true", and the
client refuses a method other than GET for any tool not marked as a read.

Writes follow GUIDELINES.md: each gets the effect of its family (RISKS) in
its description; those that can cut access, and every deletion, take a
'confirm' argument (the id of the object, or the name of the tool for a
setting); those that can cut the Internet are refused outside the
maintenance window (OMADA_MAINTENANCE_WINDOW).

Standard library only.
"""

from __future__ import annotations

import json
import os
import re
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import guards
import mcp_stdio
import tls

# Error codes of an expired or invalid access token: authenticate again.
AUTH_ERRORS = {-44106, -44111, -44112, -44113, -44114, -44116}
MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([-:]?[0-9A-Fa-f]{2}){5}$")
SITE_CACHE_SECONDS = 300
PAGE_SIZE = 100


class OmadaError(mcp_stdio.ToolError):
    """An error to report to the assistant as a failed tool call."""


# Families of changes, first match wins: (pattern, effect, cuts access, cuts
# the Internet). The pattern is searched in the operation name of tools.json,
# then in its path (lower case).
RISKS = [
    (re.compile(r"wan|internet|load_balance|ippt|disable_nat"),
     "can cut the Internet of the whole site, and remote access to this server with it", True, True),
    (re.compile(r"lan_network|lan_profile|vlan|isolate|network_mapping|oui_based"),
     "can cut the devices of the network or VLAN concerned", True, False),
    (re.compile(r"port_forwarding|oto_nat|routing|ospf|vrrp|alg|upnp|ip_mac_binding"),
     "can cut the traffic or the services that go through it", True, False),
    (re.compile(r"dhcp|dns|ddns|mdns|igmp|mld|iptv|multicast"),
     "can stop devices from getting an address, resolving names or receiving a stream", False, False),
    (re.compile(r"vpn|tunnel|tunnuel|ipsec|wireguard|remote_site|radius|gre_|sdwan"),
     "can cut the VPN tunnels and the users or sites connected through them, remote access to this server "
     "included", True, False),
    (re.compile(r"acl|firewall|attack|session_limit|session-limit|arp|mac_filter|mac-filter|blocked_countr|ids|ips|security"),
     "can block traffic between networks, to the Internet or to this server", True, False),
    (re.compile(r"url_filter|url-filter|app_control|applicationcontrol|application|threat|signature"),
     "can block websites or applications for the devices concerned", False, False),
]
DEFAULT_EFFECT = "applies at once to the live network"


def risk(op: dict[str, Any]) -> tuple[str, bool, bool]:
    """Effect of a write, whether it can cut access, whether it can cut the Internet."""
    for text in (op["name"], op.get("path", "").lower()):
        for pattern, effect, cuts, internet in RISKS:
            if pattern.search(text):
                return effect, cuts, internet
    return DEFAULT_EFFECT, False, False


def object_param(op: dict[str, Any]) -> str:
    """The path parameter naming the object changed, if any."""
    return next((p for p in reversed(op["pathParams"]) if p != "siteId"), "")


def needs_confirm(op: dict[str, Any]) -> bool:
    return not op["read"] and (op["destructive"] or risk(op)[1])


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
    text = str(value or "").strip()
    if not MAC_RE.match(text):
        raise OmadaError(f"invalid MAC address: {text!r} (expected AA-BB-CC-DD-EE-FF)")
    digits = re.sub(r"[-:]", "", text).upper()
    return "-".join(digits[i:i + 2] for i in range(0, 12, 2))


class OmadaClient:
    """Open API client: client credentials token; methods other than GET only
    for writes when allow_write is set, or for operations marked as reads."""

    def __init__(self, url: str, client_id: str, client_secret: str, omada_id: str = "",
                 verify_ssl: bool = True, timeout: float = 30.0,
                 opener: Callable[..., Any] | None = None, allow_write: bool = False, cert_fingerprint: str = "") -> None:
        if not re.match(r"^https?://", url):
            raise OmadaError("OMADA_URL must start with http:// or https://")
        self.base = url.rstrip("/")
        self.client_id, self.client_secret = client_id, client_secret
        self.omada_id = omada_id.strip()
        self.timeout = timeout
        self.allow_write = allow_write
        self.context, self._open = tls.client(self.base, verify_ssl, cert_fingerprint, opener)
        self._token, self._token_expires = "", 0.0
        self._lock = threading.Lock()
        self._sites: list[dict[str, Any]] = []
        self._sites_at = 0.0

    def _http(self, method: str, path: str, query: dict[str, Any] | None = None,
              body: Any = None, token: str | None = None) -> Any:
        url = self.base + path
        if query:
            url += "?" + urllib.parse.urlencode({k: v for k, v in query.items() if v is not None}, doseq=True)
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
                raise OmadaError(f"controller answered HTTP {exc.code} for {path}"
                                 + (" (this controller version may not have this operation)" if exc.code == 404 else "")) from None
        except (urllib.error.URLError, OSError) as exc:
            certificate = tls.explain(exc, self.base, "Certificate fingerprint")
            if certificate:
                raise OmadaError(certificate) from None
            raise OmadaError(f"cannot reach the controller at {self.base}: {getattr(exc, 'reason', exc)}") from None
        try:
            return json.loads(raw or b"{}")
        except ValueError:
            raise OmadaError(f"the controller did not answer JSON for {path}") from None

    def controller_info(self) -> dict[str, Any]:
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
        answer = self._http("POST", "/openapi/authorize/token", {"grant_type": "client_credentials"},
                            {"omadacId": omada_id, "client_id": self.client_id, "client_secret": self.client_secret})
        if answer.get("errorCode") != 0:
            raise OmadaError(f"Open API authentication refused ({answer.get('errorCode')}): {answer.get('msg')}. "
                             "Check the client ID, the client secret and the Omada ID.")
        result = answer.get("result") or {}
        self._token = str(result.get("accessToken") or "")
        if not self._token:
            raise OmadaError("the controller gave no access token")
        self._token_expires = time.monotonic() + max(float(result.get("expiresIn") or 3600) - 60, 30)
        return self._token

    def _get_token(self, force: bool = False) -> str:
        with self._lock:
            if force or not self._token or time.monotonic() >= self._token_expires:
                return self._authenticate()
            return self._token

    def request(self, method: str, path: str, query: dict[str, Any] | None = None, body: Any = None,
                version: str = "v1", read: bool = False) -> Any:
        """Call a path relative to /openapi/<version>/<omadacId>."""
        method = method.upper()
        if method not in ("GET", "POST", "PUT", "PATCH", "DELETE"):
            raise OmadaError(f"unsupported method {method}")
        if method != "GET" and not read and not self.allow_write:
            raise OmadaError(f"refused: {method} {path} (read-only server: allow changes in its settings)")
        if version not in ("v1", "v2", "v3") or not path.startswith("/") or ".." in path:
            raise OmadaError(f"invalid path {path!r}")
        full = f"/openapi/{version}/{urllib.parse.quote(self._ensure_omada_id(), safe='')}{path}"
        for attempt in range(2):
            answer = self._http(method, full, query, body, token=self._get_token(force=attempt > 0))
            code = answer.get("errorCode")
            if code in AUTH_ERRORS and attempt == 0:
                continue
            if code is None:  # not an Open API answer: an HTTP error of the controller
                raise OmadaError(describe_http_error(answer))
            if code != 0:
                raise OmadaError(f"{answer.get('msg') or 'error'} ({code})")
            return answer.get("result")
        raise OmadaError("access token refused")

    def sites(self) -> list[dict[str, Any]]:
        if not self._sites or time.monotonic() - self._sites_at > SITE_CACHE_SECONDS:
            result = self.request("GET", "/sites", {"page": 1, "pageSize": PAGE_SIZE}) or {}
            self._sites = result.get("data", []) if isinstance(result, dict) else list(result)
            self._sites_at = time.monotonic()
        return self._sites

    def site_id(self, wanted: Any, default: str = "") -> str:
        key = str(wanted or default or "").strip()
        sites = self.sites()
        if not key:
            if len(sites) == 1:
                return str(sites[0].get("siteId"))
            raise OmadaError("several sites, give the 'site' argument: " + ", ".join(str(s.get("name")) for s in sites))
        for site in sites:
            if key == str(site.get("siteId")) or key.lower() == str(site.get("name", "")).lower():
                return str(site.get("siteId"))
        raise OmadaError(f"unknown site {key!r}; sites: " + ", ".join(str(s.get("name")) for s in sites))


# ------------------------------------------------------------------ tools

SITE_ARG = {"type": "string", "description": "Site name or id. Optional when the controller has one site or a default site is set."}
PATH_PARAM = re.compile(r"\{(\w+)\}")


def load_operations(path: Path) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["tools"]


def mcp_tool(op: dict[str, Any]) -> dict[str, Any]:
    """The MCP tool of a generated operation."""
    props: dict[str, Any] = {}
    required: list[str] = []
    if "siteId" in op["pathParams"]:
        props["site"] = SITE_ARG
    for name in op["pathParams"]:
        if name == "siteId":
            continue
        props[name] = {"type": "string", "description": "MAC address, e.g. AA-BB-CC-DD-EE-FF" if name.lower().endswith("mac")
                       else f"{name} (from the matching list tool)"}
        required.append(name)
    for name, spec in op["query"].items():
        if name in ("page", "pageSize"):
            props[name] = {"type": "integer", "minimum": 1, "description": f"Default {1 if name == 'page' else PAGE_SIZE}"}
            continue
        props[name] = spec["schema"]
        if spec["required"]:
            required.append(name)
    if op.get("body"):
        props["body"] = {**op["body"]["schema"], "description": (op["body"]["schema"].get("description") or
                         "JSON body of the request. For a change, read the current value first and send it back modified.")}
        if op["body"]["required"]:
            required.append("body")
    schema: dict[str, Any] = {"type": "object", "properties": props}
    if required:
        schema["required"] = required
    description = op["description"]
    if not op["read"]:
        effect, _, internet = risk(op)
        target = object_param(op)
        rules = []
        if needs_confirm(op):
            props["confirm"] = {**guards.CONFIRM_ARG, "description": (
                f"The {target} again" if target else f"The name of this tool ({op['name']})") +
                ", once the user agreed to the change"}
            required.append("confirm")
            rules.append(f"'confirm' repeats the {target}" if target else f"'confirm' is \"{op['name']}\"")
        if internet:
            rules.append("refused outside the maintenance window, if one is set")
        description = guards.describe(description, effect=effect + ".",
                                      before="read the current value with the matching get or list tool, and tell the "
                                             "user what changes.",
                                      rules="; ".join(rules) + "." if rules else "",
                                      after="read it again to check.")
    tool = {"name": op["name"], "title": op["title"][:80], "description": description, "inputSchema": schema}
    if op["read"]:
        tool["annotations"] = {"title": tool["title"], **mcp_stdio.READ_ONLY}
    else:
        tool["annotations"] = {"title": tool["title"], "readOnlyHint": False, "destructiveHint": op["destructive"],
                               "idempotentHint": op["method"] in ("PUT", "DELETE"), "openWorldHint": False}
    return tool


class Tools:
    def __init__(self, client: OmadaClient, operations: list[dict[str, Any]], default_site: str = "",
                 window: guards.Window | None = None) -> None:
        self.client = client
        self.default_site = default_site
        self.window = window or guards.Window("")
        self.ops = {op["name"]: op for op in operations if op["read"] or client.allow_write}

    def list(self) -> list[dict[str, Any]]:
        return [mcp_tool(op) for op in self.ops.values()]

    def call(self, name: str, args: dict[str, Any]) -> Any:
        op = self.ops.get(name)
        if op is None:
            raise OmadaError(f"unknown tool {name!r}")

        def value(param: str) -> str:
            if param == "siteId":
                return self.client.site_id(args.get("site"), self.default_site)
            raw = args.get(param)
            if raw in (None, ""):
                raise OmadaError(f"missing argument {param!r}")
            text = normalize_mac(raw) if param.lower().endswith("mac") else str(raw)
            if "/" in text or ".." in text:
                raise OmadaError(f"invalid {param}: {text!r}")
            return text

        if not op["read"]:
            if needs_confirm(op):
                target = object_param(op)
                if target:
                    guards.confirm(args, args.get(target), what=target)
                else:
                    guards.confirm(args, op["name"], what="tool name")
            if risk(op)[2]:
                self.window.check(op["title"])
        path = PATH_PARAM.sub(lambda m: urllib.parse.quote(value(m.group(1)), safe=""), op["path"])
        query = {}
        for qname, spec in op["query"].items():
            if qname in args:
                query[qname] = args[qname]
            elif qname in ("page", "pageSize") and spec["required"]:
                query[qname] = 1 if qname == "page" else PAGE_SIZE
        body = args.get("body") if op.get("body") else None
        result = self.client.request(op["method"], path, query or None, body, op["version"], read=op["read"])
        if not op["read"]:
            return {"ok": True, "action": op["title"], **({"result": result} if result not in (None, {}, []) else {})}
        return result


def server(tools: Tools, info: dict[str, str], instructions: str, prefix: str) -> mcp_stdio.Server:
    return mcp_stdio.Server(tools.list(), tools.call, info, instructions, prefix)


def main(info: dict[str, str], tools_file: Path, instructions_read: str, instructions_write: str) -> int:
    env = os.environ
    missing = [k for k in ("OMADA_URL", "OMADA_CLIENT_ID", "OMADA_CLIENT_SECRET") if not env.get(k, "").strip()]
    if missing:
        mcp_stdio.log(info["name"], "missing settings: " + ", ".join(missing))
        return 2
    try:
        client = OmadaClient(env["OMADA_URL"].strip(), env["OMADA_CLIENT_ID"].strip(), env["OMADA_CLIENT_SECRET"].strip(),
                             env.get("OMADA_ID", ""), tls.parse_flag(env.get("OMADA_VERIFY_SSL"), True),
                             float(env.get("OMADA_TIMEOUT") or 30),
                             allow_write=env.get("OMADA_ALLOW_WRITE", "").strip().lower() == "true",
                             cert_fingerprint=env.get("OMADA_CERT_FINGERPRINT", ""))
        window = guards.Window(env.get("OMADA_MAINTENANCE_WINDOW", ""))
    except (mcp_stdio.ToolError, ValueError) as exc:
        mcp_stdio.log(info["name"], str(exc))
        return 2
    tools = Tools(client, load_operations(tools_file), env.get("OMADA_SITE", "").strip(), window)
    mcp_stdio.log(info["name"], f"ready, controller {client.base}, {len(tools.ops)} tools "
                  f"({'read and write' if client.allow_write else 'read-only'})")
    server(tools, info, instructions_write if client.allow_write else instructions_read, info["name"]).serve()
    return 0
