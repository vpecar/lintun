"""Server certificate fingerprints.

Two formats are in use (see the design notes):
* openconnect ``--servercert``: ``pin-sha256:`` + base64(SHA-256 of the
  certificate's SubjectPublicKeyInfo), RFC 7469 style.
* openfortivpn ``--trusted-cert`` and the sign-in window: SHA-256 of the whole
  certificate (DER), lowercase hex.

The SPKI is found with a small DER walk so no third-party module is needed.
"""

from __future__ import annotations

import base64
import hashlib
import re
import socket
import ssl


def _tlv(der: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """Parse one DER element at ``pos``: returns (tag, content start, content end)."""
    if pos + 2 > end:
        raise ValueError("truncated certificate")
    tag = der[pos]
    if tag & 0x1F == 0x1F:
        raise ValueError("unsupported ASN.1 tag")
    length = der[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4 or pos + n > end:
            raise ValueError("bad ASN.1 length")
        length = int.from_bytes(der[pos:pos + n], "big")
        pos += n
    if pos + length > end:
        raise ValueError("truncated certificate")
    return tag, pos, pos + length


def spki_der(der: bytes) -> bytes:
    """The DER-encoded SubjectPublicKeyInfo of an X.509 certificate."""
    der = bytes(der)
    tag, start, end = _tlv(der, 0, len(der))              # Certificate
    if tag != 0x30:
        raise ValueError("not a certificate")
    tag, pos, tbs_end = _tlv(der, start, end)              # TBSCertificate
    if tag != 0x30:
        raise ValueError("not a certificate")
    tag, _, nxt = _tlv(der, pos, tbs_end)
    if tag == 0xA0:                                        # [0] EXPLICIT version
        pos = nxt
    # serialNumber, signature, issuer, validity, subject
    for want in (0x02, 0x30, 0x30, 0x30, 0x30):
        tag, _, nxt = _tlv(der, pos, tbs_end)
        if tag != want:
            raise ValueError("unexpected certificate structure")
        pos = nxt
    tag, _, nxt = _tlv(der, pos, tbs_end)                  # subjectPublicKeyInfo
    if tag != 0x30:
        raise ValueError("unexpected certificate structure")
    return der[pos:nxt]


def spki_pin_from_der(der: bytes) -> str:
    """openconnect's ``pin-sha256:…`` for a DER certificate."""
    digest = hashlib.sha256(spki_der(der)).digest()
    return "pin-sha256:" + base64.b64encode(digest).decode()


def sha256_hex(der: bytes) -> str:
    """SHA-256 of the whole DER certificate, lowercase hex (openfortivpn, WebKit)."""
    return hashlib.sha256(bytes(der)).hexdigest()


def pretty_fingerprint(hexdigest: str) -> str:
    """"ab12cd…" -> "AB:12:CD:…" for display."""
    h = re.sub(r"[^0-9a-fA-F]", "", hexdigest).upper()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def der_from_pem(text: str) -> bytes:
    """The first certificate of a PEM text, as DER."""
    m = re.search(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", text, re.S)
    if not m:
        raise ValueError("no PEM certificate found")
    return base64.b64decode("".join(m.group(1).split()))


def fetch_server_cert(host: str, port: int, timeout: float = 10.0, verify: bool = False) -> bytes:
    """Connect with TLS and return the server's certificate (DER).

    By default nothing is verified: this only shows the certificate so the user
    can decide to pin it. With ``verify=True`` the system CAs and the host name
    are checked and ``ssl.SSLCertVerificationError`` is raised if they fail.
    Blocking: call it from a worker thread, never from the GUI thread.
    """
    if verify:
        ctx = ssl.create_default_context()
    else:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    with socket.create_connection((host, int(port)), timeout=timeout) as raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            der = tls.getpeercert(binary_form=True)
    if not der:
        raise ssl.SSLError("the server sent no certificate")
    return der
