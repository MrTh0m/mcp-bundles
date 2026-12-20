"""Tests for shared/tls.py against a local https server with a self-signed
certificate: checked by default, pinned by fingerprint, refused otherwise."""

import hashlib
import json
import shutil
import ssl
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "shared"))
sys.path.insert(0, str(ROOT / "bundles" / "synology" / "server"))

import tls  # noqa: E402

pytestmark = pytest.mark.skipif(not shutil.which("openssl"), reason="needs openssl")


@pytest.fixture(scope="module")
def https(tmp_path_factory):
    folder = tmp_path_factory.mktemp("cert")
    cert, key = folder / "cert.pem", folder / "key.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "2",
                    "-subj", "/CN=device.local", "-keyout", str(key), "-out", str(cert)],
                   check=True, capture_output=True)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def _answer(self):
            if self.path.startswith("/to-http"):
                self.send_response(302)
                self.send_header("Location", "http://127.0.0.1:9/plain")
                self.end_headers()
                return
            body = json.dumps({"success": True, "path": self.path}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        do_GET = do_POST = _answer

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(cert, key)
    httpd.socket = context.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    der = ssl.PEM_cert_to_DER_cert(cert.read_text())
    yield f"https://127.0.0.1:{httpd.server_address[1]}", hashlib.sha256(der).hexdigest()
    httpd.shutdown()


def get(url, verify=True, fingerprint="", path="/api"):
    context, opener = tls.client(url, verify, fingerprint)
    with opener(urllib.request.Request(url + path), timeout=10, context=context) as response:
        return json.loads(response.read())


def test_checked_by_default_and_the_error_gives_the_fingerprint(https):
    url, digest = https
    with pytest.raises(urllib.error.URLError) as err:
        get(url)
    text = tls.explain(err.value, url, "Certificate fingerprint")
    assert "not trusted" in text and tls.show_fingerprint(digest) in text
    assert "'Certificate fingerprint'" in text


def test_pinned_certificate_is_accepted_in_any_spelling(https):
    url, digest = https
    for spelling in (digest, tls.show_fingerprint(digest), "SHA256:" + tls.show_fingerprint(digest).lower(),
                     " ".join(digest[i:i + 2] for i in range(0, 64, 2))):
        assert get(url, verify=True, fingerprint=spelling)["success"] is True


def test_another_certificate_is_refused_even_with_the_check_off(https):
    url, digest = https
    wrong = "00" * 32
    with pytest.raises(urllib.error.URLError) as err:
        get(url, verify=False, fingerprint=wrong)
    assert isinstance(err.value.reason, tls.CertificateMismatch)
    text = tls.explain(err.value, url, "Certificate fingerprint")
    assert tls.show_fingerprint(digest) in text and "not the pinned one" in text


def test_check_off_accepts_any_certificate(https):
    url, _ = https
    assert get(url, verify=False)["success"] is True


def test_pinned_connection_does_not_follow_a_redirect_to_http(https):
    url, digest = https
    with pytest.raises(urllib.error.HTTPError) as err:
        get(url, fingerprint=digest, path="/to-http")
    assert err.value.code == 302


def test_settings():
    assert tls.parse_flag("", True) is True and tls.parse_flag(None, True) is True
    assert tls.parse_flag("false", True) is False and tls.parse_flag("true", False) is True
    with pytest.raises(ValueError):
        tls.normalize_fingerprint("abc")
    with pytest.raises(ValueError):
        tls.client("http://device.local", True, "ab" * 32)
    assert tls.normalize_fingerprint("") == ""


def test_other_errors_are_left_alone():
    assert tls.explain(urllib.error.URLError(ConnectionRefusedError("refused")), "https://x", "f") is None


def test_a_bundle_client_reports_the_fingerprint(https):
    import synology_mcp as sm
    url, digest = https
    client = sm.DsmClient(url, "user", "password", timeout=10)
    with pytest.raises(sm.DsmError) as err:
        client._post("entry.cgi", {"api": "SYNO.API.Info"})
    assert tls.show_fingerprint(digest) in str(err.value)
    pinned = sm.DsmClient(url, "user", "password", timeout=10, cert_fingerprint=digest)
    assert pinned._post("entry.cgi", {"api": "SYNO.API.Info"})["success"] is True
