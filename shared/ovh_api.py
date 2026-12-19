"""OVHcloud API (v1) client and the generic MCP server of the OVHcloud bundles
(ovh-domains, ovh-web-hosting, ovh-email).

A bundle ships a tools.json written by scripts/gen_ovh.py from the API
description: one tool per operation, with its method, path, parameters, kind
(read or change) and, for a change, its risk (effect, 'confirm', maintenance
window). This module turns it into MCP tools and calls the API.

Two ways to sign in, chosen in the settings:
  * application keys: application key, application secret and consumer key;
    each request is signed ($1$ + SHA-1), with the clock of the API;
  * service account (OAuth2 client credentials): client ID and secret, rights
    given by IAM policies.

Changes exist only when OVH_ALLOW_WRITE is "true", and the client refuses a
method other than GET for any tool not marked as a read. Standard library only.
"""

from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import re
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable

import guards
import mcp_stdio

ENDPOINTS = {
    "ovh-eu": "https://eu.api.ovh.com/1.0",
    "ovh-ca": "https://ca.api.ovh.com/1.0",
    "ovh-us": "https://api.us.ovhcloud.com/1.0",
}
TOKEN_URLS = {
    "ovh-eu": "https://www.ovh.com/auth/oauth2/token",
    "ovh-ca": "https://ca.ovh.com/auth/oauth2/token",
    "ovh-us": "https://us.ovhcloud.com/auth/oauth2/token",
}
DETAILS_DEFAULT, DETAILS_MAX = 50, 200
# Answers that list services (filtered by the scope), besides the service lists themselves.
SERVICE_LISTS = {"/hosting/web/attachedDomain"}
DELEGATED = "/email/domain/delegatedAccount"
ZONE_CHANGE = re.compile(r"^/domain/zone/\{zoneName\}/(record|redirection)(/|$)")


class OvhError(mcp_stdio.ToolError):
    """An error to report to the assistant as a failed tool call."""


def describe_error(code: int, answer: Any, method: str, path: str) -> str:
    message = answer.get("message") if isinstance(answer, dict) else ""
    message = str(message or "").strip()
    if code in (401, 403):
        return (f"OVHcloud refused {method} {path} (HTTP {code}): {message or 'access denied'}. With application "
                "keys, the consumer key needs this method and path in its rights; with a service account, an IAM "
                "policy must allow it.")
    if code == 404:
        return f"not found: {message or path} (check the service name and the ids, from the matching list tool)"
    if code == 409:
        return f"OVHcloud refused it (HTTP 409, conflict): {message or 'an operation is already in progress'}"
    if code == 429:
        return "OVHcloud is limiting the requests (HTTP 429): wait a little and try again"
    return f"OVHcloud answered HTTP {code} for {method} {path}" + (f": {message}" if message else "")


class OvhClient:
    """API client: signed application keys or OAuth2 service account; methods
    other than GET only for changes when allow_write is set, or for
    operations marked as reads."""

    def __init__(self, endpoint: str = "ovh-eu", application_key: str = "", application_secret: str = "",
                 consumer_key: str = "", client_id: str = "", client_secret: str = "", allow_write: bool = False,
                 timeout: float = 30.0, opener: Callable[..., Any] | None = None, base_url: str = "",
                 token_url: str = "", clock: Callable[[], float] = time.time) -> None:
        endpoint = (endpoint or "ovh-eu").strip().lower()
        if endpoint not in ENDPOINTS:
            raise OvhError(f"unknown endpoint {endpoint!r}: expected one of {', '.join(ENDPOINTS)}")
        self.endpoint = endpoint
        self.base = (base_url or ENDPOINTS[endpoint]).rstrip("/")
        self.token_url = token_url or TOKEN_URLS[endpoint]
        keys = [application_key.strip(), application_secret.strip(), consumer_key.strip()]
        oauth = [client_id.strip(), client_secret.strip()]
        if any(keys) and any(oauth):
            raise OvhError("give either application keys or a service account, not both")
        if any(keys) and not all(keys):
            raise OvhError("application keys need the application key, the application secret and the consumer key")
        if any(oauth) and not all(oauth):
            raise OvhError("a service account needs its client ID and its client secret")
        self.application_key, self.application_secret, self.consumer_key = keys
        self.client_id, self.client_secret = oauth
        self.mode = "oauth2" if all(oauth) else "keys" if all(keys) else ""
        self.allow_write = allow_write
        self.timeout = timeout
        self._open = opener or urllib.request.urlopen
        self._clock = clock
        self._delta: int | None = None
        self._token, self._token_expires = "", 0.0
        self._lock = threading.Lock()

    def describe(self) -> str:
        how = {"oauth2": "service account", "keys": "application keys"}.get(self.mode, "no credentials")
        return f"{self.endpoint} ({how})"

    # ---------------------------------------------------------------- HTTP
    def _send(self, request: urllib.request.Request) -> tuple[int, bytes]:
        try:
            with self._open(request, timeout=self.timeout) as response:
                return response.status if hasattr(response, "status") else 200, response.read()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read() or b""
        except (urllib.error.URLError, OSError) as exc:
            raise OvhError(f"cannot reach OVHcloud at {request.full_url.split('?')[0]}: "
                           f"{getattr(exc, 'reason', exc)}") from None

    def _time_delta(self) -> int:
        if self._delta is None:
            status, raw = self._send(urllib.request.Request(self.base + "/auth/time", method="GET"))
            if status != 200:
                raise OvhError(f"cannot read the time of the OVHcloud API (HTTP {status})")
            self._delta = int(json.loads(raw)) - int(self._clock())
        return self._delta

    def _oauth_token(self, force: bool = False) -> str:
        with self._lock:
            if not force and self._token and time.monotonic() < self._token_expires:
                return self._token
            data = urllib.parse.urlencode({"grant_type": "client_credentials", "client_id": self.client_id,
                                           "client_secret": self.client_secret, "scope": "all"}).encode()
            request = urllib.request.Request(self.token_url, data=data, method="POST", headers={
                "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"})
            status, raw = self._send(request)
            try:
                answer = json.loads(raw or b"{}")
            except ValueError:
                answer = {}
            if status != 200 or not answer.get("access_token"):
                reason = answer.get("error_description") or answer.get("error") or f"HTTP {status}"
                raise OvhError(f"the service account was refused ({reason}): check its client ID and secret")
            self._token = str(answer["access_token"])
            self._token_expires = time.monotonic() + max(float(answer.get("expires_in") or 3600) - 60, 30)
            return self._token

    def request(self, method: str, path: str, query: dict[str, Any] | None = None, body: Any = None,
                read: bool = False) -> Any:
        """Call a path of the API (relative to /1.0)."""
        method = method.upper()
        if method not in ("GET", "POST", "PUT", "DELETE"):
            raise OvhError(f"unsupported method {method}")
        if method != "GET" and not read and not self.allow_write:
            raise OvhError(f"refused: {method} {path} (read-only server: allow changes in its settings)")
        if not path.startswith("/") or ".." in path or "?" in path or "#" in path:
            raise OvhError(f"invalid path {path!r}")
        if not self.mode:
            raise OvhError("no credentials: give application keys or a service account in the server settings")
        url = self.base + path
        if query:
            pairs = {k: (str(v).lower() if isinstance(v, bool) else v) for k, v in query.items() if v is not None}
            if pairs:
                url += "?" + urllib.parse.urlencode(pairs, doseq=True)
        text = json.dumps(body, separators=(",", ":"), ensure_ascii=False) if body is not None else ""
        for attempt in range(2):
            headers = {"Accept": "application/json"}
            if text:
                headers["Content-Type"] = "application/json"
            if self.mode == "oauth2":
                headers["Authorization"] = "Bearer " + self._oauth_token(force=attempt > 0)
            else:
                now = str(int(self._clock()) + self._time_delta())
                signature = hashlib.sha1("+".join([self.application_secret, self.consumer_key, method, url, text,
                                                   now]).encode("utf-8")).hexdigest()
                headers.update({"X-Ovh-Application": self.application_key, "X-Ovh-Consumer": self.consumer_key,
                                "X-Ovh-Timestamp": now, "X-Ovh-Signature": "$1$" + signature})
            request = urllib.request.Request(url, data=text.encode("utf-8") if text else None, method=method,
                                             headers=headers)
            status, raw = self._send(request)
            try:
                answer = json.loads(raw) if raw.strip() else None
            except ValueError:
                answer = raw.decode("utf-8", "replace")[:300]
            if status == 401 and self.mode == "oauth2" and attempt == 0:
                continue  # expired token: get a new one once
            if status >= 400:
                raise OvhError(describe_error(status, answer, method, path))
            return answer
        raise OvhError("the access token was refused")


# ------------------------------------------------------------------ scope

class Scope:
    """The services this server may use: an allow list (empty: all) and a
    deny list, names or patterns with * (e.g. nidobyte.fr, *.fr); the deny
    list wins. Case is ignored."""

    def __init__(self, allow: str = "", deny: str = "") -> None:
        self.allow = self._parse(allow)
        self.deny = self._parse(deny)

    @staticmethod
    def _parse(text: str) -> list[str]:
        return [p.strip().lower() for p in re.split(r"[,;\s]+", text or "") if p.strip()]

    def __bool__(self) -> bool:
        return bool(self.allow or self.deny)

    def allows(self, name: Any) -> bool:
        key = str(name or "").strip().lower()
        if any(fnmatch.fnmatchcase(key, pattern) for pattern in self.deny):
            return False
        return not self.allow or any(fnmatch.fnmatchcase(key, pattern) for pattern in self.allow)

    def check(self, name: str, what: str = "service") -> None:
        if not self.allows(name):
            raise guards.Refused(f"the {what} {name!r} is outside the services this server may use "
                                 f"({self.describe()}); the user can change them in the server settings")

    def describe(self) -> str:
        parts = []
        if self.allow:
            parts.append("only " + ", ".join(self.allow))
        if self.deny:
            parts.append("never " + ", ".join(self.deny))
        return "; ".join(parts) or "all"


def mail_domain(address: Any) -> str:
    return str(address or "").rsplit("@", 1)[-1]


# ------------------------------------------------------------------ tools

PATH_PARAM = re.compile(r"\{(\w+)\}")
SERVICE_CACHE_SECONDS = 300


def load_operations(path: Path) -> list[dict[str, Any]]:
    return json.loads(path.read_text(encoding="utf-8"))["tools"]


def arg_name(op: dict[str, Any], field: str) -> str:
    """Argument name of a body field (renamed when a path or query parameter has the same name)."""
    taken = {p["name"] for p in op["pathParams"]} | set(op["query"])
    return f"{field}_value" if field in taken else field


def confirm_target(op: dict[str, Any]) -> str:
    """The path parameter whose value 'confirm' repeats: the object changed, else the service."""
    params = PATH_PARAM.findall(op["path"])
    return params[-1] if params else ""


def after(op: dict[str, Any]) -> str:
    if ZONE_CHANGE.match(op["path"]):
        return "call refresh_zone to publish the zone, then read the record again."
    if op["method"] == "DELETE":
        return "list again to check it is gone; OVHcloud may finish it through a task (task tools)."
    return "read it again with the matching get or list tool; OVHcloud may apply it through a task (task tools)."


def mcp_tool(op: dict[str, Any]) -> dict[str, Any]:
    """The MCP tool of a generated operation."""
    props: dict[str, Any] = {}
    required: list[str] = []
    for param in op["pathParams"]:
        name = param["name"]
        schema = dict(param["schema"])
        if schema.get("type") in ("integer", "number"):
            schema = {"type": ["integer", "string"], **{k: v for k, v in schema.items() if k != "type"}}
        if name == op.get("serviceParam"):
            schema["description"] = ("Name of the service, e.g. example.com. Optional when the account has only "
                                     "one, or when a default service is set.")
        else:
            schema.setdefault("description", f"{name} (from the matching list tool)")
            required.append(name)
        props[name] = schema
    for name, spec in op["query"].items():
        props[name] = spec["schema"]
        if spec["required"]:
            required.append(name)
    for field, spec in op.get("bodyFields", {}).items():
        name = arg_name(op, field)
        props[name] = spec["schema"]
        if spec["required"]:
            required.append(name)
    if op.get("body"):
        schema = dict(op["body"]["schema"])
        schema["description"] = (schema.get("description", "") + ". " if schema.get("description") else "") + \
            ("JSON body. For an update, read the object first and send back only the fields to change."
             if op["method"] == "PUT" else "JSON body of the request.")
        props["body"] = schema
        if op["body"]["required"]:
            required.append("body")
    if op.get("itemPath"):
        props["details"] = {"type": "boolean", "description": (
            "Also read each item (one request per item, at most 'limit'). Without it, only ids are returned.")}
        props["limit"] = {"type": "integer", "minimum": 1, "maximum": DETAILS_MAX,
                          "description": f"With details: how many items to read (default {DETAILS_DEFAULT})."}
    description = op["description"]
    if op["read"]:
        if op.get("itemPath"):
            description += ". Returns ids; set details to read the items too"
    else:
        rules = []
        if op.get("confirm"):
            target = confirm_target(op)
            props["confirm"] = {**guards.CONFIRM_ARG, "description": (
                f"The {target} again, once the user agreed to the change")}
            required.append("confirm")
            rules.append(f"'confirm' repeats the {target}")
        if op.get("window"):
            rules.append("refused outside the maintenance window, if one is set")
        description = guards.describe(description, effect=op["effect"] + ".",
                                      before="read the current state with the matching get or list tool, and tell "
                                             "the user what changes.",
                                      rules="; ".join(rules) + "." if rules else "", after=after(op))
    schema: dict[str, Any] = {"type": "object", "properties": props, "additionalProperties": False}
    if required:
        schema["required"] = required
    tool = {"name": op["name"], "title": op["title"][:80], "description": description, "inputSchema": schema}
    if op["read"]:
        tool["annotations"] = {"title": tool["title"], **mcp_stdio.READ_ONLY}
    else:
        tool["annotations"] = {"title": tool["title"], "readOnlyHint": False, "destructiveHint": op["destructive"],
                               "idempotentHint": op["method"] in ("PUT", "DELETE"), "openWorldHint": False}
    return tool


class Tools:
    def __init__(self, client: OvhClient, operations: list[dict[str, Any]], default_service: str = "",
                 window: guards.Window | None = None, scope: Scope | None = None) -> None:
        self.client = client
        self.default_service = default_service.strip()
        self.window = window or guards.Window("")
        self.scope = scope or Scope()
        self.ops = {op["name"]: op for op in operations if op["read"] or client.allow_write}
        self.listings = {op["serviceList"] for op in operations if op.get("serviceList")} | SERVICE_LISTS
        self._services: dict[str, tuple[float, list[str]]] = {}

    def list(self) -> list[dict[str, Any]]:
        return [mcp_tool(op) for op in self.ops.values()]

    def service(self, op: dict[str, Any], given: Any) -> str:
        if str(given or "").strip():
            name = str(given).strip()
            self.scope.check(name)
            return name
        if self.default_service:
            self.scope.check(self.default_service, "default service")
            return self.default_service
        listing = op.get("serviceList") or ""
        cached = self._services.get(listing)
        if not cached or time.monotonic() - cached[0] > SERVICE_CACHE_SECONDS:
            names = self.client.request("GET", listing) or []
            cached = (time.monotonic(), [str(n) for n in names if self.scope.allows(n)])
            self._services[listing] = cached
        names = cached[1]
        if len(names) == 1:
            return names[0]
        if not names:
            raise OvhError(f"no service at {listing}" + (f" within the services this server may use "
                                                          f"({self.scope.describe()})" if self.scope else ""))
        raise OvhError(f"several services, give '{op['serviceParam']}': " + ", ".join(names[:30]))

    def call(self, name: str, args: dict[str, Any]) -> Any:
        op = self.ops.get(name)
        if op is None:
            raise OvhError(f"unknown tool {name!r}")
        values: dict[str, str] = {}
        for param in op["pathParams"]:
            pname = param["name"]
            if pname == op.get("serviceParam"):
                text = self.service(op, args.get(pname))
            else:
                raw = args.get(pname)
                if raw in (None, ""):
                    raise OvhError(f"missing argument {pname!r}")
                text = str(raw).strip()
            if "/" in text or ".." in text or not text:
                raise OvhError(f"invalid {pname}: {text!r}")
            if op["path"].startswith(DELEGATED + "/{") and pname == "email":
                self.scope.check(mail_domain(text), "domain of this address")
            values[pname] = text
        if not op["read"]:
            if op.get("confirm"):
                target = confirm_target(op)
                guards.confirm(args, values.get(target), what=target)
            if op.get("window"):
                self.window.check(op["title"])
        path = PATH_PARAM.sub(lambda m: urllib.parse.quote(values[m.group(1)], safe="@"), op["path"])
        query = {q: args[q] for q in op["query"] if args.get(q) not in (None, "")}
        body: Any = None
        if op.get("body") and args.get("body") is not None:
            body = args["body"]
        fields = {f: args[arg_name(op, f)] for f in op.get("bodyFields", {}) if arg_name(op, f) in args}
        if fields:
            body = {**(body if isinstance(body, dict) else {}), **fields}
        result = self.client.request(op["method"], path, query or None, body, read=op["read"])
        if op["read"]:
            result = self.in_scope(op, result)
            if op.get("itemPath") and args.get("details") and isinstance(result, list):
                return self.details(op, values, result, args.get("limit"))
            return result
        answer: dict[str, Any] = {"ok": True, "action": op["title"], "effect": op["effect"]}
        if result not in (None, {}, [], ""):
            answer["result"] = result
        if ZONE_CHANGE.match(op["path"]):
            answer["next"] = "call refresh_zone to publish the change"
        return answer

    def in_scope(self, op: dict[str, Any], result: Any) -> Any:
        """Leave out of a list of services the ones outside the scope."""
        if not self.scope or not isinstance(result, list):
            return result
        if op["path"] in self.listings:
            return [n for n in result if self.scope.allows(n)]
        if op["path"] == DELEGATED:
            return [a for a in result if self.scope.allows(mail_domain(a))]
        return result

    def details(self, op: dict[str, Any], values: dict[str, str], ids: list[Any], limit: Any) -> dict[str, Any]:
        try:
            limit = max(1, min(int(limit or DETAILS_DEFAULT), DETAILS_MAX))
        except (TypeError, ValueError):
            limit = DETAILS_DEFAULT
        item_param = PATH_PARAM.findall(op["itemPath"])[-1]
        items = []
        for ident in ids[:limit]:
            path = PATH_PARAM.sub(lambda m: urllib.parse.quote(str(ident) if m.group(1) == item_param
                                                               else values[m.group(1)], safe="@"), op["itemPath"])
            items.append(self.client.request("GET", path))
        return {"count": len(ids), "read": len(items), "complete": len(items) == len(ids), "entries": items}


def server(tools: Tools, info: dict[str, str], instructions: str, prefix: str) -> mcp_stdio.Server:
    return mcp_stdio.Server(tools.list(), tools.call, info, instructions, prefix)


def main(info: dict[str, str], tools_file: Path, instructions_read: str, instructions_write: str) -> int:
    env = os.environ
    allow_write = env.get("OVH_ALLOW_WRITE", "").strip().lower() == "true"
    try:
        client = OvhClient(env.get("OVH_ENDPOINT", "") or "ovh-eu", env.get("OVH_APPLICATION_KEY", ""),
                           env.get("OVH_APPLICATION_SECRET", ""), env.get("OVH_CONSUMER_KEY", ""),
                           env.get("OVH_CLIENT_ID", ""), env.get("OVH_CLIENT_SECRET", ""), allow_write,
                           float(env.get("OVH_TIMEOUT") or 30))
        window = guards.Window(env.get("OVH_MAINTENANCE_WINDOW", ""))
        scope = Scope(env.get("OVH_SERVICES", ""), env.get("OVH_EXCLUDED_SERVICES", ""))
    except (mcp_stdio.ToolError, ValueError) as exc:
        mcp_stdio.log(info["name"], str(exc))
        return 2
    tools = Tools(client, load_operations(tools_file), env.get("OVH_SERVICE", ""), window, scope)
    if scope:
        limit = (f" This server is limited to these services: {scope.describe()}; the others are left out of "
                 "the lists and refused.")
        instructions_read, instructions_write = instructions_read + limit, instructions_write + limit
    if not client.mode:
        mcp_stdio.log(info["name"], "no credentials yet: the tools are listed, calls will ask for them")
    mcp_stdio.log(info["name"], f"ready, {client.describe()}, services: {scope.describe()}, {len(tools.ops)} tools "
                  f"({'read and write' if client.allow_write else 'read-only'})")
    server(tools, info, instructions_write if client.allow_write else instructions_read, info["name"]).serve()
    return 0
