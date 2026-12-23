#!/usr/bin/env python3
"""Generate the tools of the Omada family bundles from the Omada Open API.

    python3 scripts/gen_omada.py omada-network      write bundles/omada-network/server/tools.json
    python3 scripts/gen_omada.py omada-vpn          the same for another family
    python3 scripts/gen_omada.py --list             families and operation counts

The Open API description comes from the OpenAPI file of the Omada Go SDK
(github.com/Tohaker/omada-go-sdk, MIT), generated from the specification
TP-Link publishes; it is read at a pinned commit, so a run gives the same
tools until SPEC_COMMIT changes. It is only needed here: the bundles ship
the generated tools.json, never the specification.

Each Open API operation of the tags of a family becomes one tool: its name
comes from the operationId, its parameters from the path, query and body
of the operation, its kind (read or write) from the method. The steps of
the controller's web wizards (check, confirm, "auto effect"...), cellular
and pre-configuration operations are left out: they make no sense alone.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC_COMMIT = "6f0bafa8fdb133d7917572100297b6276e47f1db"
SPEC_URL = f"https://raw.githubusercontent.com/Tohaker/omada-go-sdk/{SPEC_COMMIT}/omada/api/openapi.yaml"
CACHE = ROOT / ".cache" / f"omada-openapi-{SPEC_COMMIT[:12]}.yaml"

FAMILIES = {
    "omada-network": {
        "tags": ["Wired Network", "Routing", "NAT", "Disable Nat", "DHCP Reservation", "DNS", "IP-MAC Binding",
                 "UPnP", "IPTV", "mDNS", "Lan Multicast", "OUI Based VLAN", "VRRP", "OSPF"],
    },
    "omada-vpn": {
        "tags": ["VPN", "SSL VPN", "Wireguard VPN", "Remote Access", "SD-WAN", "EoGRE Tunnel"],
        # Wizard steps of the SD-WAN pages, value checks of the VPN form, and the
        # certificate files (an upload and a binary download): not useful alone.
        "exclude": r"/sdwan/sdwan-group/(auto/|map/|recommend/|[^/]+/firstCheck)|/vpn/(certificate|checkUsed|checkValue)$"
                   r"|/vpn/[^/]+/checkUsed$|/ssl-vpn-server/certificate$",
    },
    "omada-security": {
        "tags": ["ACL", "Firewall", "IDS/IPS", "Wireless IDS/IPS", "URL Filtering", "Application Control",
                 "Attack Defense", "Threat Management", "Global Security", "MAC Filtering", "Arp Detection",
                 "Dhcp Snooping", "Session Limit"],
    },
}
# Steps of the web wizards, cellular, pre-configuration: not useful alone.
EXCLUDE = re.compile(
    r"/(check|param-check|ports-check|confirm|auto-effect-devices|auto-select-devices|brief-process|process"
    r"|device-support-ports|band-scan|isp-scan|change-model|models|lte|unsupportedFunction|delete-check"
    r"|es|es-native|stack/ports|devices/ports|import|import-result|export|batch-export)(/|$)"
    r"|/files/"
)
READ_POST = re.compile(r"^(get|query|obtain|list|search)\b", re.IGNORECASE)
DESTRUCTIVE = re.compile(r"\b(delete|remove|reset|reboot|forget|unbind|clear|terminate)\b", re.IGNORECASE)
TEXT_MAX = 200


def load_spec() -> dict:
    import yaml  # only needed to generate

    if not CACHE.exists():
        CACHE.parent.mkdir(parents=True, exist_ok=True)
        with urllib.request.urlopen(SPEC_URL, timeout=120) as response:
            CACHE.write_bytes(response.read())
    return yaml.safe_load(CACHE.read_text(encoding="utf-8"))


def short(text: str | None, limit: int = TEXT_MAX) -> str:
    text = re.sub(r"<[^>]+>", " ", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


def snake(name: str) -> str:
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])", "_", name.replace("-", "_"))
    return re.sub(r"_+", "_", re.sub(r"\W", "_", name)).strip("_").lower()


class Resolver:
    """Inline the $ref of a schema, with a depth limit, short texts."""

    def __init__(self, spec: dict) -> None:
        self.schemas = spec.get("components", {}).get("schemas", {})

    def resolve(self, node, depth: int = 0, seen: tuple = ()):
        if not isinstance(node, dict):
            return node
        if "$ref" in node:
            name = node["$ref"].rsplit("/", 1)[-1]
            if name in seen or depth > 5:
                return {"type": "object", "description": short(f"{name} (see the API documentation)")}
            return self.resolve(self.schemas.get(name, {}), depth + 1, seen + (name,))
        out = {}
        for key, value in node.items():
            if key in ("example", "examples", "xml", "externalDocs", "title", "readOnly", "writeOnly", "deprecated"):
                continue
            if key == "description":
                out[key] = short(value)
            elif key == "properties":
                out[key] = {k: self.resolve(v, depth + 1, seen) for k, v in value.items()}
            elif key in ("items", "additionalProperties") and isinstance(value, dict):
                out[key] = self.resolve(value, depth + 1, seen)
            elif key in ("allOf", "oneOf", "anyOf"):
                out[key] = [self.resolve(v, depth + 1, seen) for v in value]
            elif key in ("type", "enum", "required", "format", "minimum", "maximum", "minLength", "maxLength",
                         "minItems", "maxItems", "pattern", "default"):
                out[key] = value
        return out


def operations(spec: dict, tags: list[str]):
    for path, ops in spec["paths"].items():
        if "/msp/" in path or "sitetemplates" in path or not path.startswith("/openapi/"):
            continue
        for method, op in ops.items():
            if method not in ("get", "post", "put", "patch", "delete") or not isinstance(op, dict):
                continue
            if (op.get("tags") or [""])[0] in tags:
                yield path, method.upper(), op


def build(family: str, spec: dict) -> list[dict]:
    resolver = Resolver(spec)
    tags = FAMILIES[family]["tags"]
    extra = FAMILIES[family].get("exclude")
    raw = []
    for path, method, op in operations(spec, tags):
        match = re.match(r"^/openapi/(v\d)/\{omadacId\}(/.*)$", path)
        if not match or EXCLUDE.search(match.group(2)):
            continue
        if extra and re.search(extra, match.group(2)):
            continue
        raw.append((match.group(1), match.group(2), method, op))
    # The oldest version of a path answers the most controllers: drop a
    # newer version of the same method and path.
    have = {(rel, method) for version, rel, method, _ in raw if version == "v1"}
    tools, names = [], set()
    for version, rel, method, op in sorted(raw, key=lambda r: (r[1], r[2], r[0])):
        if version != "v1" and (rel, method) in have:
            continue
        summary = short(op.get("summary") or op.get("operationId") or rel, 120)
        read = method == "GET" or (method == "POST" and bool(READ_POST.match(summary)))
        name = snake(op.get("operationId") or f"{method}_{rel}")
        name = re.sub(r"_\d+$", "", re.sub(r"^get_grid_", "list_", name))[:56]
        if name in names:
            name = f"{name}_{version}"
        names.add(name)
        path_params, query = [], {}
        for param in op.get("parameters") or []:
            where, pname = param.get("in"), param.get("name")
            if pname in ("omadacId",) or where not in ("path", "query"):
                continue
            schema = resolver.resolve(param.get("schema") or {"type": "string"})
            if param.get("description"):
                schema["description"] = short(param["description"])
            if where == "path":
                path_params.append(pname)
            else:
                query[pname] = {"schema": schema, "required": bool(param.get("required"))}
        body = None
        content = ((op.get("requestBody") or {}).get("content") or {})
        media = content.get("application/json") or next(iter(content.values()), None)
        if media and media.get("schema"):
            body = {"schema": resolver.resolve(media["schema"]),
                    "required": bool((op.get("requestBody") or {}).get("required"))}
        description = summary
        details = short(op.get("description"))
        if details and details.lower() != summary.lower():
            description += ". " + details
        tools.append({
            "name": name, "title": summary, "description": description,
            "method": method, "version": version, "path": rel,
            "pathParams": path_params, "query": query, "body": body,
            "read": read, "destructive": method == "DELETE" or bool(DESTRUCTIVE.search(summary)),
            "tag": (op.get("tags") or [""])[0],
        })
    return tools


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("family", nargs="?", choices=sorted(FAMILIES))
    parser.add_argument("--list", action="store_true", help="families and tool counts")
    args = parser.parse_args()
    spec = load_spec()
    families = sorted(FAMILIES) if args.list or not args.family else [args.family]
    for family in families:
        tools = build(family, spec)
        reads = sum(t["read"] for t in tools)
        print(f"{family}: {len(tools)} tools ({reads} reads, {len(tools) - reads} writes)")
        if args.list:
            continue
        target = ROOT / "bundles" / family / "server" / "tools.json"
        target.write_text(json.dumps({"source": SPEC_URL, "tools": tools}, ensure_ascii=False, indent=1) + "\n",
                          encoding="utf-8")
        print(f"  {target.relative_to(ROOT)}: {target.stat().st_size // 1024} KiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
