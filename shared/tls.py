"""TLS of the HTTP clients of the bundles: a certificate checked by the system
authorities, or a certificate pinned by its SHA-256 fingerprint.

Devices on a home network (an Omada controller, DSM reached by its IP
address, a Freebox) often have a self-signed certificate, or one issued for
another name. Turning the check off lets anyone on the network read the
password or token sent to the device. Pinning keeps the check: the client
accepts only the certificate whose fingerprint was given, whoever signed it.

    context, opener = tls.client(url, verify=True, fingerprint="")
    with opener(request, timeout=30, context=context) as response: ...

When the check fails, tls.explain() turns the error into a sentence that
gives the fingerprint of the certificate the device showed, to compare with
the one the device displays in its own settings before pinning it.

Standard library only.
"""

from __future__ import annotations

import hashlib
import http.client
import re
import socket
import ssl
import urllib.error
import urllib.parse
import urllib.request
from typing import Any, Callable

Opener = Callable[..., Any]


class CertificateMismatch(ssl.SSLError):
    """The device showed another certificate than the pinned one."""


def parse_flag(value: str | None, default: bool) -> bool:
    """"true" / "false" from a setting; empty: the default."""
    text = (value or "").strip().lower()
    if not text:
        return default
    return text in ("true", "1", "yes", "on")


def normalize_fingerprint(text: str | None) -> str:
    """The SHA-256 fingerprint as 64 lowercase hex digits; "" when empty.
    Accepts AA:BB:..., aa bb ..., with or without a "SHA256" prefix."""
    raw = (text or "").strip()
    if not raw:
        return ""
    raw = re.sub(r"(?i)^sha-?256\s*[:=]?\s*", "", raw)
    digits = re.sub(r"[\s:\-]", "", raw).lower()
    if not re.fullmatch(r"[0-9a-f]{64}", digits):
        raise ValueError("the certificate fingerprint must be a SHA-256 fingerprint: "
                         "64 hexadecimal digits, with or without ':' between pairs")
    return digits


def show_fingerprint(digits: str) -> str:
    return ":".join(digits[i:i + 2] for i in range(0, len(digits), 2)).upper()


def fingerprint_of(der: bytes) -> str:
    return hashlib.sha256(der).hexdigest()


def _pinned_opener(pin: str) -> Opener:
    class Connection(http.client.HTTPSConnection):
        def connect(self) -> None:
            super().connect()
            der = self.sock.getpeercert(binary_form=True) or b""
            got = fingerprint_of(der)
            if got != pin:
                self.close()
                raise CertificateMismatch(
                    f"the certificate shown is not the pinned one (fingerprint {show_fingerprint(got)}, "
                    f"expected {show_fingerprint(pin)}): someone may be intercepting the connection, "
                    "or the device has a new certificate")

    class Handler(urllib.request.HTTPSHandler):
        def https_open(self, req: urllib.request.Request) -> Any:
            return self.do_open(Connection, req, context=self._context)

    class Redirect(urllib.request.HTTPRedirectHandler):
        # A redirect must not leave the pinned https connection.
        def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ANN001
            if not newurl.lower().startswith("https://"):
                return None
            return super().redirect_request(req, fp, code, msg, headers, newurl)

    def open_(request: Any, timeout: float | None = None, context: ssl.SSLContext | None = None) -> Any:
        director = urllib.request.OpenerDirector()
        for handler in (Handler(context=context), Redirect(), urllib.request.HTTPDefaultErrorHandler(),
                        urllib.request.HTTPErrorProcessor()):
            director.add_handler(handler)
        return director.open(request, timeout=timeout)

    return open_


def client(url: str, verify: bool = True, fingerprint: str = "",
           opener: Opener | None = None) -> tuple[ssl.SSLContext, Opener]:
    """The SSL context and the open function of a client.

    fingerprint: pins the certificate (the system authorities and the name
    are then not checked: the fingerprint says which certificate to trust).
    verify: without a fingerprint, check the certificate against the system
    authorities and the host name; off, any certificate is accepted.
    opener: replaces the open function (tests)."""
    pin = normalize_fingerprint(fingerprint)
    if pin and not url.lower().startswith("https://"):
        raise ValueError("a certificate fingerprint needs an https:// address")
    context = ssl.create_default_context()
    if pin or not verify:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    if opener is not None:
        return context, opener
    return context, (_pinned_opener(pin) if pin else urllib.request.urlopen)


def server_fingerprint(url: str, timeout: float = 10.0) -> str:
    """The fingerprint of the certificate the server at url shows, "" when it
    cannot be read."""
    parts = urllib.parse.urlsplit(url)
    if parts.scheme.lower() != "https" or not parts.hostname:
        return ""
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((parts.hostname, parts.port or 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=parts.hostname) as tls_sock:
                return fingerprint_of(tls_sock.getpeercert(binary_form=True) or b"")
    except (OSError, ValueError):
        return ""


def explain(error: BaseException, url: str, setting: str, timeout: float = 10.0) -> str | None:
    """A sentence for a certificate error, None for any other error.
    setting: the name of the fingerprint field, to tell where to paste it."""
    reason = getattr(error, "reason", error)
    if isinstance(reason, CertificateMismatch):
        return str(reason)
    if not isinstance(reason, ssl.SSLCertVerificationError):
        return None
    shown = server_fingerprint(url, timeout)
    text = f"the certificate of {urllib.parse.urlsplit(url).netloc} is not trusted ({reason.verify_message or reason})."
    if shown:
        text += (f" It has the SHA-256 fingerprint {show_fingerprint(shown)}. If it is the one the device"
                 f" shows in its own settings, paste it in '{setting}' to trust this certificate only.")
    return text
