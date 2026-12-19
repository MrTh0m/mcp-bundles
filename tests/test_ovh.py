"""Tests for the OVHcloud bundles (shared/ovh_api.py and the tools.json of
ovh-domains, ovh-web-hosting, ovh-email) against a fake OVHcloud API."""

import hashlib
import json
import re
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, urlparse

import jsonschema
import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "shared"))

import guards  # noqa: E402
import ovh_api as oa  # noqa: E402

FAMILIES = sorted(p.parent.parent for p in ROOT.glob("bundles/ovh-*/server/tools.json"))
DOMAINS = ROOT / "bundles" / "ovh-domains" / "server" / "tools.json"
EMAIL = ROOT / "bundles" / "ovh-email" / "server" / "tools.json"
AK, AS, CK = "app-key", "app-secret", "consumer-key"
SERVER_TIME = 1_800_000_000
LEFT_OUT = re.compile(r"/(terminate|confirmTermination|changeContact|authInfo|requestBoost)$|/localSeo/")


class FakeOvh:
    """The parts of the API the tests use: /auth/time, an OAuth2 token
    endpoint, domains and a DNS zone with records; signatures checked."""

    def __init__(self, zones=("example.com",)):
        self.zones = list(zones)
        self.records = {1: {"id": 1, "fieldType": "A", "subDomain": "www", "target": "192.0.2.1", "ttl": 0},
                        2: {"id": 2, "fieldType": "MX", "subDomain": "", "target": "1 mx1.mail.ovh.net.", "ttl": 0}}
        self.seen = []  # (method, path, query, body)
        self.tokens = []
        self.bad_signatures = 0
        self.expire_next = False
        self.deny = set()
        handler = self._handler()
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def close(self):
        self.httpd.shutdown()

    @property
    def writes(self):
        return [s for s in self.seen if s[0] != "GET"]

    def _handler(self):
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def _send(self, status, payload):
                data = json.dumps(payload).encode() if payload is not None else b""
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

            def _handle(self, method):
                url = urlparse(self.path)
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b""
                if url.path == "/oauth2/token":
                    form = parse_qs(raw.decode())
                    if form.get("client_secret") != ["cs"] or form.get("grant_type") != ["client_credentials"]:
                        return self._send(401, {"error": "invalid_client"})
                    token = f"tok-{len(fake.tokens) + 1}"
                    fake.tokens.append(token)
                    return self._send(200, {"access_token": token, "expires_in": 3600, "token_type": "Bearer"})
                if url.path == "/1.0/auth/time":
                    return self._send(200, SERVER_TIME)
                refused = self._refused(method, raw)
                if refused:
                    return self._send(refused, {"message": "Invalid signature or token"})
                path = url.path[len("/1.0"):]
                body = json.loads(raw) if raw else None
                fake.seen.append((method, path, parse_qs(url.query), body))
                if (method, path) in fake.deny:
                    return self._send(403, {"message": f"This call has not been granted"})
                return self._route(method, path, parse_qs(url.query), body)

            def _refused(self, method, raw):
                """0 when authorized, else the HTTP status of the refusal."""
                bearer = self.headers.get("Authorization", "")
                if bearer:
                    if fake.expire_next:
                        fake.expire_next = False
                        return 401
                    return 0 if bearer == "Bearer " + (fake.tokens[-1] if fake.tokens else "") else 401
                ts = self.headers.get("X-Ovh-Timestamp", "")
                full = f"{fake.url}{self.path}"
                expected = "$1$" + hashlib.sha1("+".join([AS, CK, method, full, raw.decode(), ts]).encode()).hexdigest()
                ok = (self.headers.get("X-Ovh-Application") == AK and self.headers.get("X-Ovh-Consumer") == CK
                      and self.headers.get("X-Ovh-Signature") == expected and abs(int(ts or 0) - SERVER_TIME) < 30)
                if not ok:
                    fake.bad_signatures += 1
                return 0 if ok else 403

            def _route(self, method, path, query, body):
                if path == "/domain/zone" and method == "GET":
                    return self._send(200, fake.zones)
                if path == "/domain" and method == "GET":
                    return self._send(200, fake.zones)
                match = re.fullmatch(r"/domain/zone/([^/]+)", path)
                if match and method == "GET" and match.group(1) in fake.zones:
                    return self._send(200, {"name": match.group(1), "hasDnsAnycast": False})
                match = re.fullmatch(r"/domain/zone/([^/]+)/record", path)
                if match and method == "GET":
                    kind = (query.get("fieldType") or [None])[0]
                    return self._send(200, [i for i, r in fake.records.items() if not kind or r["fieldType"] == kind])
                if match and method == "POST":
                    ident = max(fake.records) + 1
                    fake.records[ident] = {"id": ident, **body}
                    return self._send(200, fake.records[ident])
                match = re.fullmatch(r"/domain/zone/([^/]+)/record/(\d+)", path)
                if match:
                    ident = int(match.group(2))
                    if ident not in fake.records:
                        return self._send(404, {"message": "The requested object (id = %d) does not exist" % ident})
                    if method == "GET":
                        return self._send(200, fake.records[ident])
                    if method == "PUT":
                        fake.records[ident].update(body or {})
                        return self._send(200, None)
                    if method == "DELETE":
                        del fake.records[ident]
                        return self._send(200, None)
                if re.fullmatch(r"/domain/zone/[^/]+/refresh", path) and method == "POST":
                    return self._send(200, None)
                if re.fullmatch(r"/domain/[^/]+/nameServers/update", path) and method == "POST":
                    return self._send(200, {"id": 7, "function": "DomainDnsUpdate", "status": "todo"})
                if re.fullmatch(r"/domain/zone/[^/]+/dynHost/login/[^/]+", path) and method == "GET":
                    return self._send(200, {"login": "home-x", "subDomain": "home", "password": "s3cret"})
                return self._send(404, {"message": f"Got an invalid (or empty) URL: {path}"})

            def do_GET(self):
                self._handle("GET")

            def do_POST(self):
                self._handle("POST")

            def do_PUT(self):
                self._handle("PUT")

            def do_DELETE(self):
                self._handle("DELETE")

        return Handler


@pytest.fixture
def api():
    fake = FakeOvh()
    yield fake
    fake.close()


def keys_client(fake, allow_write=False):
    return oa.OvhClient("ovh-eu", AK, AS, CK, allow_write=allow_write, base_url=fake.url + "/1.0",
                        clock=lambda: SERVER_TIME + 500)  # local clock 500 s ahead: the API time is used


def oauth_client(fake, allow_write=False):
    return oa.OvhClient("ovh-eu", client_id="cid", client_secret="cs", allow_write=allow_write,
                        base_url=fake.url + "/1.0", token_url=fake.url + "/oauth2/token")


def call(fake, name, args=None, allow_write=False, client=None, window="", service="", tools_file=DOMAINS,
         allow="", deny=""):
    client = client or keys_client(fake, allow_write)
    tools = oa.Tools(client, oa.load_operations(tools_file), service, guards.Window(window), oa.Scope(allow, deny))
    result = oa.server(tools, {"name": "t", "version": "1"}, "", "t").call_tool(name, args or {})
    text = result["content"][0]["text"]
    return result["isError"], (text if result["isError"] else json.loads(text))


# ------------------------------------------------------------ generated tools

@pytest.mark.parametrize("family", FAMILIES, ids=lambda p: p.name)
def test_generated_tools_are_sound(family):
    ops = oa.load_operations(family / "server" / "tools.json")
    names = [op["name"] for op in ops]
    assert len(names) == len(set(names)) and 50 <= len(ops) <= 200
    for op in ops:
        assert len(op["name"]) <= 64 and re.fullmatch(r"[a-z][a-z0-9_]*", op["name"]), op["name"]
        assert op["path"].startswith("/") and ".." not in op["path"]
        assert not LEFT_OUT.search(op["path"]), op["path"]
        tool = oa.mcp_tool(op)
        jsonschema.Draft7Validator.check_schema(tool["inputSchema"])
        assert tool["annotations"]["readOnlyHint"] is op["read"]
        if op["read"]:
            assert op["method"] == "GET" or op["path"].endswith("/usage")
            continue
        assert op["effect"] and "EFFECT:" in tool["description"] and "AFTER:" in tool["description"]
        if op["method"] == "DELETE":
            assert tool["annotations"]["destructiveHint"] is True and op["confirm"]
        if op["confirm"]:
            assert "confirm" in tool["inputSchema"]["required"]
        assert len(json.dumps(tool)) < 12000, op["name"]


def test_risky_operations_are_guarded():
    ops = {op["name"]: op for op in oa.load_operations(DOMAINS)}
    for name in ("update_name_servers", "create_name_server", "enable_zone_dnssec", "disable_zone_dnssec",
                 "reset_zone", "import_zone", "restore_zone_history"):
        assert ops[name]["confirm"] and ops[name]["window"], name
    assert ops["update_zone_record"]["confirm"] and not ops["update_zone_record"]["window"]
    assert not ops["create_zone_record"]["confirm"]
    hosting = {op["name"]: op for op in oa.load_operations(ROOT / "bundles/ovh-web-hosting/server/tools.json")}
    for name in ("restore_snapshot_hosting", "restore_database_dump", "import_database", "change_configuration_ovh_config"):
        assert hosting[name]["confirm"] and hosting[name]["window"], name
    email = {op["name"]: op for op in oa.load_operations(EMAIL)}
    assert email["delete_account"]["confirm"] and email["delete_account"]["destructive"]
    assert email["change_dns_mx_filter"]["window"] and email["change_password_account"]["confirm"]
    assert email["get_delegated_account_usage"]["read"]


def test_body_fields_do_not_shadow_path_parameters():
    for family in FAMILIES:
        for op in oa.load_operations(family / "server" / "tools.json"):
            names = [p["name"] for p in op["pathParams"]] + list(op["query"]) + \
                [oa.arg_name(op, f) for f in op.get("bodyFields", {})]
            assert len(names) == len(set(names)), op["name"]


# ------------------------------------------------------------ sign-in

def test_application_keys_sign_every_request_with_the_api_clock(api):
    error, result = call(api, "list_zone_record", {"zoneName": "example.com", "fieldType": "MX"})
    assert not error and result == [2]
    assert api.bad_signatures == 0
    assert api.seen[-1][:3] == ("GET", "/domain/zone/example.com/record", {"fieldType": ["MX"]})


def test_signature_covers_the_body(api):
    error, result = call(api, "create_zone_record", {"zoneName": "example.com", "body": {
        "fieldType": "TXT", "subDomain": "_test", "target": "\"hello été\""}}, allow_write=True)
    assert not error and api.bad_signatures == 0
    assert result["result"]["fieldType"] == "TXT" and "refresh_zone" in result["next"]


def test_service_account_gets_a_token_and_renews_it_once(api):
    client = oauth_client(api)
    error, result = call(api, "list_zone_record", {"zoneName": "example.com"}, client=client)
    assert not error and sorted(result) == [1, 2] and api.tokens == ["tok-1"]
    api.expire_next = True
    error, result = call(api, "list_zone_record", {"zoneName": "example.com"}, client=client)
    assert not error and api.tokens == ["tok-1", "tok-2"]


def test_wrong_service_account_is_explained(api):
    client = oa.OvhClient("ovh-eu", client_id="cid", client_secret="nope", base_url=api.url + "/1.0",
                          token_url=api.url + "/oauth2/token")
    error, text = call(api, "list_zone", client=client)
    assert error and "service account was refused (invalid_client)" in text


def test_credentials_must_be_complete_and_single():
    with pytest.raises(oa.OvhError, match="not both"):
        oa.OvhClient("ovh-eu", AK, AS, CK, client_id="c", client_secret="s")
    with pytest.raises(oa.OvhError, match="consumer key"):
        oa.OvhClient("ovh-eu", AK, AS, "")
    with pytest.raises(oa.OvhError, match="unknown endpoint"):
        oa.OvhClient("ovh-fr", AK, AS, CK)
    client = oa.OvhClient()
    with pytest.raises(oa.OvhError, match="no credentials"):
        client.request("GET", "/domain")


def test_refused_rights_are_explained(api):
    api.deny.add(("GET", "/domain/zone/example.com/record"))
    error, text = call(api, "list_zone_record", {"zoneName": "example.com"})
    assert error and "HTTP 403" in text and "rights" in text and "This call has not been granted" in text


# ------------------------------------------------------------ reads

def test_read_only_server_lists_and_sends_reads_only(api):
    tools = oa.Tools(keys_client(api), oa.load_operations(DOMAINS))
    names = {t["name"] for t in tools.list()}
    assert "list_zone_record" in names and "delete_zone_record" not in names
    error, text = call(api, "delete_zone_record", {"zoneName": "example.com", "id": 1, "confirm": "1"})
    assert error and "unknown tool" in text
    with pytest.raises(oa.OvhError, match="read-only"):
        keys_client(api).request("DELETE", "/domain/zone/example.com/record/1")
    assert api.writes == []


def test_single_service_is_found_alone_several_are_listed(api):
    error, result = call(api, "list_zone_record", {})
    assert not error and sorted(result) == [1, 2]
    api.zones.append("example.org")
    error, text = call(api, "list_zone_record", {})
    assert error and "several services" in text and "example.org" in text
    error, result = call(api, "list_zone_record", {}, service="example.com")
    assert not error


def test_details_reads_the_items(api):
    error, result = call(api, "list_zone_record", {"zoneName": "example.com", "details": True, "limit": 1})
    assert not error and result["count"] == 2 and result["read"] == 1 and result["complete"] is False
    assert result["entries"][0]["target"] in ("192.0.2.1", "1 mx1.mail.ovh.net.")


def test_secrets_are_hidden(api):
    error, result = call(api, "get_zone_dyn_host_login", {"zoneName": "example.com", "login": "home-x"})
    assert not error and result["password"] == "<hidden>" and result["subDomain"] == "home"


def test_not_found_is_described(api):
    error, text = call(api, "get_zone_record", {"zoneName": "example.com", "id": 99})
    assert error and text.startswith("not found") and "does not exist" in text


def test_path_values_cannot_escape(api):
    error, text = call(api, "get_zone_record", {"zoneName": "example.com", "id": "../1"})
    assert error and "invalid id" in text


# ------------------------------------------------------------ changes and guardrails

def test_update_needs_confirm_of_the_record(api):
    args = {"zoneName": "example.com", "id": 1, "body": {"target": "192.0.2.9"}}
    error, text = call(api, "update_zone_record", args, allow_write=True)
    assert error and text.startswith("refused:") and "'1'" in text
    error, text = call(api, "update_zone_record", {**args, "confirm": "2"}, allow_write=True)
    assert error and text.startswith("refused:")
    assert api.writes == []
    error, result = call(api, "update_zone_record", {**args, "confirm": "1"}, allow_write=True)
    assert not error and result["ok"] and api.records[1]["target"] == "192.0.2.9"
    assert api.writes == [("PUT", "/domain/zone/example.com/record/1", {}, {"target": "192.0.2.9"})]


def test_delete_and_refresh(api):
    error, _ = call(api, "delete_zone_record", {"zoneName": "example.com", "id": 2, "confirm": "2"}, allow_write=True)
    assert not error and 2 not in api.records
    error, result = call(api, "refresh_zone", {"zoneName": "example.com"}, allow_write=True)
    assert not error and result["ok"]
    assert api.writes[-1][:2] == ("POST", "/domain/zone/example.com/refresh")


def test_name_servers_only_in_the_window_and_confirmed(api):
    args = {"serviceName": "example.com", "body": {"nameServers": [{"host": "dns1.example.net"}]}}
    error, text = call(api, "update_name_servers", {**args, "confirm": "example.com"}, allow_write=True,
                       window="00:00-00:00")  # an empty window: never inside
    assert error and "maintenance window" in text and api.writes == []
    error, text = call(api, "update_name_servers", args, allow_write=True)
    assert error and "'confirm' must repeat the serviceName" in text
    error, result = call(api, "update_name_servers", {**args, "confirm": "example.com"}, allow_write=True)
    assert not error and result["result"]["status"] == "todo"


def test_confirm_uses_the_service_found_alone(api):
    args = {"body": {"nameServers": [{"host": "dns1.example.net"}]}, "confirm": "example.com"}
    error, result = call(api, "update_name_servers", args, allow_write=True)
    assert not error and api.writes[-1][1] == "/domain/example.com/nameServers/update"


# ------------------------------------------------------------ allowed and excluded services

def test_scope_matching():
    scope = oa.Scope("nidobyte.fr, *.example.com", "old.example.com")
    assert scope.allows("NidoByte.fr") and scope.allows("shop.example.com")
    assert not scope.allows("old.example.com") and not scope.allows("other.fr")
    assert oa.Scope().allows("anything") and not oa.Scope()
    assert not oa.Scope("", "*.org").allows("example.org") and oa.Scope("", "*.org").allows("example.com")


def test_lists_leave_out_services_outside_the_scope(api):
    api.zones[:] = ["nidobyte.fr", "example.com", "example.org"]
    error, result = call(api, "list_zone", allow="nidobyte.fr")
    assert not error and result == ["nidobyte.fr"]
    error, result = call(api, "list_domain", deny="*.org")
    assert not error and result == ["nidobyte.fr", "example.com"]
    error, result = call(api, "list_zone", {"details": True}, allow="nidobyte.fr")
    assert not error and result["count"] == 1 and result["entries"][0]["name"] == "nidobyte.fr"


def test_services_outside_the_scope_are_refused(api):
    api.zones[:] = ["nidobyte.fr", "example.com"]
    error, text = call(api, "list_zone_record", {"zoneName": "example.com"}, allow="nidobyte.fr")
    assert error and text.startswith("refused:") and "only nidobyte.fr" in text
    assert not any(s[1].startswith("/domain/zone/example.com") for s in api.seen)
    error, text = call(api, "list_zone_record", {"zoneName": "example.com"}, deny="example.com")
    assert error and text.startswith("refused:")
    error, text = call(api, "list_zone_record", {}, service="example.com", allow="nidobyte.fr")
    assert error and "default service" in text


def test_single_allowed_service_is_found_alone(api):
    api.zones[:] = ["nidobyte.fr", "example.com"]
    error, text = call(api, "list_zone_record", {})
    assert error and "several services" in text
    error, result = call(api, "get_zone_record", {"id": 1}, allow="nidobyte.fr")
    assert not error and api.seen[-1][1] == "/domain/zone/nidobyte.fr/record/1"


def test_changes_outside_the_scope_are_refused_before_confirm(api):
    args = {"zoneName": "example.com", "id": 1, "body": {"target": "192.0.2.9"}, "confirm": "1"}
    error, text = call(api, "update_zone_record", args, allow_write=True, allow="nidobyte.fr")
    assert error and text.startswith("refused:") and api.writes == []


def test_delegated_addresses_follow_their_domain():
    tools = oa.Tools(oa.OvhClient("ovh-eu", AK, AS, CK), oa.load_operations(EMAIL), scope=oa.Scope("nidobyte.fr"))
    op = tools.ops["list_delegated_account"]
    assert tools.in_scope(op, ["a@nidobyte.fr", "b@example.com"]) == ["a@nidobyte.fr"]
    with pytest.raises(guards.Refused):
        tools.call("get_delegated_account", {"email": "b@example.com"})
