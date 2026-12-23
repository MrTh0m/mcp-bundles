"""Shared pieces of the built-in MCP servers (Omada, Freebox...).

A minimal MCP server over stdio, handshake era (the add-on bridge translates
for clients of the 2026-07-28 revision), plus helpers that keep answers short
and free of secrets. Standard library only.
"""

from __future__ import annotations

import json
import re
import sys
from typing import Any, Callable

PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05")
READ_ONLY = {"readOnlyHint": True, "destructiveHint": False, "idempotentHint": True, "openWorldHint": False}
SECRET_KEYS = re.compile(r"(pass(word|phrase)?|psk|secret|key|token)$", re.IGNORECASE)
# Names that end like a secret but are not one: a public key (WireGuard peer,
# DNSSEC), or the search and sort keys of a list.
NOT_SECRET = re.compile(r"(public|pub)_?key$|^(search|sort)_?key$", re.IGNORECASE)


class ToolError(Exception):
    """An error reported to the assistant as a failed tool call."""


def log(prefix: str, message: str) -> None:
    """A line on stderr. The add-on prefixes it with the server name, so the
    prefix is only written when the server runs on its own (a terminal)."""
    print(message if not sys.stderr.isatty() else f"[{prefix}] {message}", file=sys.stderr, flush=True)


# Lists that say "nothing found" when empty: kept, so that an empty answer
# is not mistaken for a missing one.
KEEP_EMPTY = {"entries", "kinds", "rare"}


def compact(value: Any) -> Any:
    """Drop empty values to keep answers short (except the KEEP_EMPTY lists)."""
    if isinstance(value, dict):
        out = {k: compact(v) for k, v in value.items()}
        return {k: v for k, v in out.items() if v not in (None, "", [], {}) or (k in KEEP_EMPTY and v == [])}
    if isinstance(value, list):
        return [compact(v) for v in value]
    return value


def is_secret(name: Any) -> bool:
    name = str(name)
    return bool(SECRET_KEYS.search(name)) and not NOT_SECRET.search(name)


def scrub(value: Any) -> Any:
    """Replace anything that looks like a secret (Wi-Fi keys, tokens...)."""
    if isinstance(value, dict):
        return {k: ("<hidden>" if is_secret(k) and not isinstance(v, (dict, list, bool)) else scrub(v))
                for k, v in value.items()}
    if isinstance(value, list):
        return [scrub(v) for v in value]
    return value


def schema(properties: dict[str, Any] | None = None, required: list[str] | None = None) -> dict[str, Any]:
    out: dict[str, Any] = {"type": "object", "properties": properties or {}, "additionalProperties": False}
    if required:
        out["required"] = required
    return out


def read_only(tools: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Add the read-only annotations to every tool."""
    for tool in tools:
        tool["annotations"] = {"title": tool.get("title", tool["name"]), **READ_ONLY}
    return tools


class Server:
    """JSON-RPC over stdio: initialize, ping, tools/list, tools/call."""

    def __init__(self, tools: list[dict[str, Any]], call: Callable[[str, dict[str, Any]], Any],
                 info: dict[str, str], instructions: str, log_prefix: str) -> None:
        self.tools = tools
        self.names = {t["name"] for t in tools}
        self.call = call
        self.info = info
        self.instructions = instructions
        self.prefix = log_prefix

    def handle(self, message: dict[str, Any]) -> dict[str, Any] | None:
        method = message.get("method")
        ident = message.get("id")
        params = message.get("params") or {}
        if ident is None:  # notification
            return None
        if method == "initialize":
            asked = params.get("protocolVersion")
            result: Any = {
                "protocolVersion": asked if asked in PROTOCOLS else PROTOCOLS[1],
                "capabilities": {"tools": {"listChanged": False}},
                "serverInfo": self.info,
                "instructions": self.instructions,
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": self.tools}
        elif method == "tools/call":
            result = self.call_tool(str(params.get("name") or ""), params.get("arguments") or {})
        else:
            return {"jsonrpc": "2.0", "id": ident, "error": {"code": -32601, "message": f"method not found: {method}"}}
        return {"jsonrpc": "2.0", "id": ident, "result": result}

    def call_tool(self, name: str, arguments: Any) -> dict[str, Any]:
        if not isinstance(arguments, dict):
            return tool_error("arguments must be an object")
        if name not in self.names:
            return tool_error(f"unknown tool {name!r}")
        try:
            data = scrub(compact(self.call(name, arguments)))
        except ToolError as exc:
            return tool_error(str(exc))
        except Exception as exc:  # never crash the shared process on a bad answer
            log(self.prefix, f"{name}: unexpected error: {exc!r}")
            return tool_error(f"unexpected error: {exc}")
        text = json.dumps(data, ensure_ascii=False, separators=(",", ":"))
        return {"content": [{"type": "text", "text": text}], "isError": False}

    def serve(self, stdin=sys.stdin, stdout=sys.stdout) -> None:
        for line in stdin:
            line = line.strip()
            if not line:
                continue
            try:
                message = json.loads(line)
            except ValueError:
                reply: dict[str, Any] | None = {"jsonrpc": "2.0", "id": None,
                                                "error": {"code": -32700, "message": "parse error"}}
            else:
                reply = self.handle(message) if isinstance(message, dict) else {
                    "jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}}
            if reply is not None:
                stdout.write(json.dumps(reply, ensure_ascii=False) + "\n")
                stdout.flush()


def tool_error(text: str) -> dict[str, Any]:
    return {"content": [{"type": "text", "text": text}], "isError": True}
