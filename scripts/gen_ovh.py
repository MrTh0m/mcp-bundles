#!/usr/bin/env python3
"""Generate the tools of the OVHcloud bundles from the OVHcloud API (v1).

    python3 scripts/gen_ovh.py ovh-domains        write bundles/ovh-domains/server/tools.json
    python3 scripts/gen_ovh.py --list             families and tool counts
    python3 scripts/gen_ovh.py --live ovh-email   read the schemas on eu.api.ovh.com instead

The API description is the one OVHcloud publishes (https://eu.api.ovh.com/1.0/
<api>.json). By default it is read at a pinned commit of
github.com/UrielCh/api-ovh-node (MIT), which keeps a copy of these files, so a
run gives the same tools until SPEC_COMMIT changes; --live reads the current
files from OVHcloud. It is only needed here: the bundles ship the generated
tools.json, never the description.

Each operation of the API of a family becomes one tool, named after its method
and path; its arguments come from the path, query and body parameters, typed
from the models of the API. Each change gets the risk of its family (RISKS of
the family): what it can cut, whether it takes 'confirm', whether it is only
allowed in the maintenance window. Left out: deprecated operations, contract
and billing operations (termination, contact change, renewal, transfers out,
boosts), the transfer code of a domain (a secret), and products sold apart
(local SEO, registrar data, extension catalog, domain contacts).
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC_COMMIT = "edbd42e89ca711f64ad85063086f5d77625598d3"
SPEC_URL = f"https://raw.githubusercontent.com/UrielCh/api-ovh-node/{SPEC_COMMIT}/code/gen/models/ovh-api/{{file}}.ts"
LIVE_URL = "https://eu.api.ovh.com/1.0/{api}.json"
CACHE = ROOT / ".cache"
TEXT_MAX = 200
# Descriptions that say nothing.
GENERIC = {"request body", "missing description", ""}

# Contract, billing and products sold apart: not tools (see the docstring).
EXCLUDE = re.compile(
    r"/(terminate|confirmTermination|changeContact|serviceInfosUpdate|requestBoost|outgoingTransfer/approve"
    r"|ukOutgoingTransfer|ukRegistrars|authInfo|migrateDelegationV3toV6)$"
    r"|/localSeo(/|$)|^/domain/(data|extensions|contact|configurationRule)(/|$)"
)
EXCLUDE_METHOD = {("PUT", re.compile(r"/serviceInfos$"))}

# Risk of a change, first match wins: (methods or "", path pattern, effect,
# cuts access, maintenance window only). A change that cuts access takes
# 'confirm', except when it only creates something. Deletions always take it.
ZONE_NOTE = "the change is live once the zone is refreshed (refresh_zone), then as DNS caches expire (TTL)"
FAMILIES = {
    "ovh-domains": {
        "apis": [("domain", "domain")],
        "prefix": "/domain",
        "root": "domain",
        "service": {"serviceName": "/domain", "zoneName": "/domain/zone"},
        "risks": [
            ("", r"/nameServers?(/|$)|/glueRecord|/dsRecord|/dnssec$",
             "changes the name servers or DNSSEC of the domain: a mistake makes the domain, its web site and its "
             "e-mail unreachable, for up to 48 hours (registry and resolver caches)", "always", True),
            ("", r"/zone/\{zoneName\}/(reset|import)$|/history/\{creationDate\}/restore$",
             "replaces the whole DNS zone: every record not in the new content is lost, which can cut the web "
             "site and the e-mail of the domain; " + ZONE_NOTE, True, True),
            ("", r"/zone/\{zoneName\}/(record|redirection)(/|$)",
             "changes where names of the zone point: can cut the web site, the e-mail or the services of the "
             "names concerned; " + ZONE_NOTE, True, False),
            ("", r"/dynHost/",
             "changes the dynamic DNS of the zone: a wrong record or login cuts the access through that name",
             True, False),
            ("", r"/zone/\{zoneName\}/refresh$",
             "publishes the zone as it is now on the name servers: every pending record change goes live", False,
             False),
            ("", r"/zone/\{zoneName\}/soa$",
             "changes the SOA of the zone (default TTL, refresh and expiry times of the secondary servers)", True,
             False),
            ("", r"/task/\{id\}/(cancel|accelerate|relaunch)$",
             "acts on a pending operation of the registry or of the DNS servers", False, False),
            ("", r"/option/",
             "removes an option of the service (e.g. DNS anycast): it stops at once", True, False),
            ("PUT", r"^/domain/\{serviceName\}$",
             "changes the domain settings (transfer lock, DNS server type): unlocking allows transfers out",
             True, False),
        ],
        "default": "changes the domain settings at the registrar",
    },
    "ovh-web-hosting": {
        "apis": [("hosting-web", "hosting/web")],
        "prefix": "/hosting/web",
        "root": "hosting",
        "service": {"serviceName": "/hosting/web"},
        "risks": [
            ("", r"/restoreSnapshot$|/(copyRestore|restore|import)$",
             "replaces the current content (files or database) with the backup or the file: every change made "
             "since is lost, and the sites can be down during the restore", True, True),
            ("", r"/ovhConfig/\{id\}/(changeConfiguration|rollback)$|/runtime(/|$)|/configuration$|/envVar(/|$)",
             "changes the runtime of the sites (PHP version, engine, environment): sites not compatible stop "
             "working at once", True, True),
            ("", r"/attachedDomain(/|$)|/ssl(/|$)|/freedom/|/cdn/",
             "changes how the domains of the hosting are served (attached domains, HTTPS certificate, CDN): can "
             "take a site offline or show certificate errors", True, False),
            ("", r"/user(/|$)|/ownLogs/|/module/\{id\}/changePassword$|/database/\{name\}/changePassword$",
             "changes who can reach the files, logs or databases (FTP/SSH users, passwords): scripts and people "
             "using the old access are cut", True, False),
            ("", r"/database(/|$)|/dump/",
             "changes the databases of the hosting: deletions are final, sites using them stop working", True,
             False),
            ("", r"/cron(/|$)",
             "changes the scheduled tasks of the hosting", False, False),
            ("", r"/email(/|$)",
             "changes the sending of e-mail by the scripts of the hosting (block, unblock, purge)", True, False),
            ("", r"/module(/|$)",
             "installs or removes a CMS module (WordPress...): a removal deletes its files and database", True,
             False),
            ("", r"/(request|ovhConfigRefresh)$",
             "starts an operation on the whole hosting", True, False),
        ],
        "default": "changes the web hosting at once",
    },
    "ovh-email": {
        "apis": [("email-domain", "email/domain")],
        "prefix": "/email/domain",
        "root": "email_domain",
        "service": {"domain": "/email/domain"},
        "risks": [
            ("", r"/changeDnsMXFilter$",
             "changes the MX records of the domain: a mistake stops the e-mail of the whole domain", True, True),
            ("", r"/migrate$",
             "moves the mailbox and its content to another service", True, True),
            ("", r"/account(/\{accountName\})?$|/delegatedAccount/\{email\}$",
             "creates, changes or deletes a mailbox: a deletion destroys every message in it", True, False),
            ("", r"/changePassword$|/delegation(/|$)|/acl(/|$)",
             "changes who can open the mailboxes: mail apps using the old password are cut", True, False),
            ("", r"/redirection(/|$)|/responder(/|$)|/filter(/|$)",
             "changes where incoming mail goes (redirections, filters, automatic replies): a mistake can lose "
             "or send away incoming mail", True, False),
            ("", r"/mailingList(/|$)",
             "changes a mailing list, its options, moderators or subscribers", True, False),
        ],
        "default": "changes the e-mail service of the domain",
    },
}

# POST operations that only read.
READ_POST = re.compile(r"/delegatedAccount/\{email\}/usage$")
# Clearer names than the ones made from the path.
RENAMES = {
    "create_zone_dnssec": "enable_zone_dnssec",
    "delete_zone_dnssec": "disable_zone_dnssec",
    "list_attached_domain_get": "find_hosting_by_attached_domain",
    "ovh_config_refresh_hosting": "refresh_ovh_config",
    "list_tasks": "list_task",
    "get_tasks": "get_task",
    "change_redirection_redirection": "change_redirection",
    "usage_delegated_account": "get_delegated_account_usage",
    "list_account_migrate_destination_email_address": "list_account_migrate_addresses",
    "get_account_migrate_destination_email_address": "get_account_migrate_address",
    "get_account_migrate_destination_email_address_check_migrate": "check_account_migrate",
    "migrate_account_migrate_destination_email_address": "migrate_account",
    "change_dns_mx_filter_email_domain": "change_dns_mx_filter",
}


def short(text: str | None, limit: int = TEXT_MAX) -> str:
    text = re.sub(r"<[^>]+>", " ", str(text or ""))
    text = re.sub(r"\s+", " ", text).strip()
    return text if len(text) <= limit else text[: limit - 1].rsplit(" ", 1)[0] + "…"


def snake(name: str) -> str:
    name = re.sub(r"(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])", "_", name.replace("-", "_").replace(".", "_"))
    return re.sub(r"_+", "_", re.sub(r"\W", "_", name)).strip("_").lower()


def load_api(file: str, api: str, live: bool) -> dict:
    CACHE.mkdir(parents=True, exist_ok=True)
    if live:
        url, cache = LIVE_URL.format(api=api), CACHE / f"ovh-live-{file}.json"
    else:
        url, cache = SPEC_URL.format(file=file), CACHE / f"ovh-{SPEC_COMMIT[:12]}-{file}.json"
    if not cache.exists():
        with urllib.request.urlopen(url, timeout=120) as response:
            text = response.read().decode("utf-8")
        if not live:  # a TypeScript module: export const schema: Schema = {...};
            text = text[text.index("= {") + 2:].rstrip().rstrip(";")
        cache.write_text(json.dumps(json.loads(text)), encoding="utf-8")
    return json.loads(cache.read_text(encoding="utf-8"))


class Types:
    """JSON schemas from the types of the OVHcloud API."""

    PRIMITIVES = {
        "string": "string", "text": "string", "password": "string", "ip": "string", "ipv4": "string",
        "ipv6": "string", "ipBlock": "string", "ipv4Block": "string", "ipv6Block": "string", "uuid": "string",
        "phoneNumber": "string", "date": "string", "datetime": "string", "time": "string", "duration": "string",
        "long": "integer", "int": "integer", "double": "number", "boolean": "boolean",
    }
    FORMATS = {"datetime": "date-time", "date": "date", "uuid": "uuid"}

    def __init__(self, models: dict) -> None:
        self.models = models

    def schema(self, type_name: str, depth: int = 0, writable: bool = False) -> dict:
        type_name = type_name.strip()
        if type_name.endswith("[]"):
            return {"type": "array", "items": self.schema(type_name[:-2], depth + 1, writable)}
        match = re.match(r"^map\[[^\]]+\](.+)$", type_name)
        if match:
            return {"type": "object", "additionalProperties": self.schema(match.group(1), depth + 1, writable)}
        if type_name in self.PRIMITIVES:
            out = {"type": self.PRIMITIVES[type_name]}
            if type_name in self.FORMATS:
                out["format"] = self.FORMATS[type_name]
            return out
        model = self.models.get(type_name)
        if not model:
            return {"type": "string"}
        if model.get("enum"):
            return {"type": "integer" if model.get("enumType") == "long" else "string", "enum": model["enum"]}
        if depth > 3:
            return {"type": "object", "description": short(f"{type_name} (see the API documentation)")}
        props, required = {}, []
        for name, prop in (model.get("properties") or {}).items():
            if writable and prop.get("readOnly"):
                continue
            schema = self.schema(prop.get("fullType") or prop.get("type") or "string", depth + 1, writable)
            if prop.get("description"):
                schema["description"] = short(prop["description"])
            props[name] = schema
            if writable and prop.get("required"):
                required.append(name)
        out = {"type": "object", "properties": props}
        if required:
            out["required"] = required
        if model.get("description") and model["description"].strip().lower() not in GENERIC:
            out["description"] = short(model["description"])
        return out


def tool_name(method: str, rel: str, rest_segments: list[str], lists: set[str], gets: set[str], root: str) -> str:
    """get_x, list_x, create_x, update_x, delete_x, or <action>_x."""
    segments = [s for s in rel.strip("/").split("/") if s and not s.startswith("{")]
    ends_with_param = rel.rstrip("/").endswith("}")
    if method == "GET":
        verb = "list" if (rel in lists and not ends_with_param) else "get"
    elif method == "PUT":
        verb = "update"
    elif method == "DELETE":
        verb = "delete"
    elif not ends_with_param and (rel in lists or rel in gets) and segments:
        verb = "create"
    else:
        verb, segments = snake(segments[-1]) if segments else "do", segments[:-1]
    noun = "_".join(snake(s) for s in segments) or root
    return f"{verb}_{noun}"


def build(family: str, live: bool = False) -> list[dict]:
    spec = FAMILIES[family]
    tools: list[dict] = []
    names: set[str] = set()
    for file, api in spec["apis"]:
        doc = load_api(file, api, live)
        types = Types(doc.get("models") or {})
        prefix = spec["prefix"]
        ops = []
        for entry in doc["apis"]:
            for op in entry["operations"]:
                ops.append((entry["path"], op))
        lists = {p for p, o in ops if o["httpMethod"] == "GET" and str(o.get("responseType", "")).endswith("[]")}
        gets = {p for p, o in ops if o["httpMethod"] == "GET"}
        root = spec["root"]
        for path, op in ops:
            method = op["httpMethod"].upper()
            status = (op.get("apiStatus") or {}).get("value", "PRODUCTION")
            if status in ("DEPRECATED", "DELETED") or EXCLUDE.search(path):
                continue
            if any(method == m and pattern.search(path) for m, pattern in EXCLUDE_METHOD):
                continue
            rel = path[len(prefix):] if path.startswith(prefix) else path
            # The service name is the first path parameter: drop it from the noun.
            name = tool_name(method, rel, [], {p[len(prefix):] for p in lists}, {p[len(prefix):] for p in gets},
                             root)
            name = re.sub(r"_+", "_", name)
            name = RENAMES.get(name, name)[:56]
            if name in names:
                name = f"{name}_{snake(method)}"
            names.add(name)
            path_params, query, body_fields, body = [], {}, {}, None
            for param in op.get("parameters") or []:
                kind, pname = param["paramType"], param.get("name")
                schema = types.schema(param.get("fullType") or param.get("dataType") or "string",
                                      writable=kind == "body")
                if param.get("description") and param["description"].strip().lower() not in GENERIC:
                    schema["description"] = short(param["description"])
                if kind == "path":
                    path_params.append({"name": pname, "schema": schema})
                elif kind == "query":
                    if pname == "iamTags":
                        continue
                    query[pname] = {"schema": schema, "required": bool(param.get("required"))}
                elif kind == "body" and pname:
                    body_fields[pname] = {"schema": schema, "required": bool(param.get("required"))}
                elif kind == "body":
                    body = {"schema": schema, "required": bool(param.get("required", True))}
            order = re.findall(r"\{(\w+)\}", path)  # the API does not list them in path order
            path_params.sort(key=lambda p: order.index(p["name"]) if p["name"] in order else len(order))
            read = method == "GET" or bool(method == "POST" and READ_POST.search(path))
            summary = short(op.get("description") or f"{method} {path}", 160)
            if summary.endswith("."):
                summary = summary[:-1]
            if status in ("ALPHA", "BETA"):
                summary += f" (OVHcloud: {status.lower()} operation)"
            tool = {
                "name": name, "title": short(summary, 80), "description": summary, "method": method, "path": path,
                "pathParams": path_params, "query": query, "bodyFields": body_fields, "body": body, "read": read,
                "returns": op.get("responseType", ""),
            }
            if read and method == "GET" and path in lists:
                item = next((p for p in gets if p.startswith(path + "/{") and p.count("/") == path.count("/") + 1),
                            None)
                if item and str(op.get("responseType", "")).rstrip("[]") in ("string", "long", "uuid", "datetime"):
                    tool["itemPath"] = item
            if not read:
                effect, cuts, window = risk(spec, method, path)
                destructive = method == "DELETE" or bool(re.search(r"/(reset|restore|restoreSnapshot|import|"
                                                                   r"copyRestore|rollback|migrate)$", path))
                creates = method == "POST" and name.startswith("create_")
                tool.update({
                    "effect": effect, "destructive": destructive,
                    "confirm": destructive or cuts == "always" or (bool(cuts) and not creates),
                    "window": window,
                })
            tools.append(tool)
    for tool in tools:
        params = [p["name"] for p in tool["pathParams"]]
        tool["serviceParam"] = params[0] if params and params[0] in spec["service"] else ""
        if tool["serviceParam"]:
            tool["serviceList"] = spec["service"][tool["serviceParam"]]
    return tools


def risk(spec: dict, method: str, path: str) -> tuple[str, bool | str, bool]:
    for methods, pattern, effect, cuts, window in spec["risks"]:
        if (not methods or method in methods.split(",")) and re.search(pattern, path[len(spec["prefix"]):] if
                                                                       path.startswith(spec["prefix"]) else path):
            return effect, cuts, window
    return spec["default"], False, False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("family", nargs="?", choices=sorted(FAMILIES))
    parser.add_argument("--list", action="store_true", help="families and tool counts")
    parser.add_argument("--live", action="store_true", help="read the schemas on eu.api.ovh.com")
    args = parser.parse_args()
    families = sorted(FAMILIES) if args.list or not args.family else [args.family]
    for family in families:
        tools = build(family, args.live)
        reads = sum(t["read"] for t in tools)
        print(f"{family}: {len(tools)} tools ({reads} reads, {len(tools) - reads} changes)")
        if args.list:
            continue
        source = "live: " + LIVE_URL if args.live else SPEC_URL
        target = ROOT / "bundles" / family / "server" / "tools.json"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(json.dumps({"source": source, "tools": tools}, ensure_ascii=False, indent=1) + "\n",
                          encoding="utf-8")
        print(f"  {target.relative_to(ROOT)}: {target.stat().st_size // 1024} KiB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
