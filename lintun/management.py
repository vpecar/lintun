"""Pure-Python helpers for the OpenVPN management protocol (no Qt)."""

from __future__ import annotations

import base64
import re
import time
from dataclasses import dataclass

STATE_NAMES = {
    "CONNECTING", "WAIT", "AUTH", "GET_CONFIG", "ASSIGN_IP", "ADD_ROUTES",
    "CONNECTED", "RECONNECTING", "EXITING", "RESOLVE", "TCP_CONNECT",
    "AUTH_PENDING",
}

NEED_RE = re.compile(r"^Need '([^']+)' (username/password|password)(?: SC:(\d+),(.*))?$")
VERIFY_FAILED_RE = re.compile(r"^Verification Failed: '([^']+)'(?: \['(.*)'\])?$")
CRV1_RE = re.compile(r"^CRV1:([^:]*):([^:]*):([^:]*):(.*)$")
NEED_OK_RE = re.compile(r"^Need '([^']+)' confirmation MSG:(.*)$")
NEED_STR_RE = re.compile(r"^Need '([^']+)' input MSG:(.*)$")


def quote(value: str) -> str:
    """Quote a string argument for a management command."""
    if "\n" in value or "\r" in value:
        raise ValueError("Management arguments cannot contain newlines")
    return '"' + value.replace("\\", "\\\\").replace('"', '\\"') + '"'


def b64(s: str) -> str:
    return base64.b64encode(s.encode()).decode()


def b64decode(s: str) -> str:
    try:
        return base64.b64decode(s).decode(errors="replace")
    except (ValueError, TypeError):
        return ""


@dataclass
class StateInfo:
    timestamp: int
    name: str
    description: str = ""
    local_ip: str = ""
    remote_ip: str = ""
    remote_port: str = ""
    local_ipv6: str = ""


def parse_state(payload: str) -> StateInfo | None:
    """Parse the body of a >STATE: line or a line of `state` history."""
    f = payload.split(",")
    if len(f) < 2 or f[1] not in STATE_NAMES:
        return None
    try:
        ts = int(f[0])
    except ValueError:
        return None
    get = lambda i: f[i] if len(f) > i else ""
    return StateInfo(ts, f[1], get(2), get(3), get(4), get(5), get(8))


def parse_log(payload: str) -> str | None:
    """Parse a >LOG: body ("time,flags,message") into a display line."""
    f = payload.split(",", 2)
    if len(f) != 3 or not f[0].isdigit():
        return None
    ts = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(int(f[0])))
    flag = {"F": "FATAL ", "N": "ERROR ", "W": "WARN ", "D": "DEBUG "}.get(f[1], "")
    return f"{ts} {flag}{f[2]}"


@dataclass
class PasswordRequest:
    kind: str                     # e.g. "Auth", "Private Key", "HTTP Proxy"
    need_username: bool
    static_challenge: str | None = None
    challenge_echo: bool = False
    # Set when answering a dynamic (CRV1) challenge
    crv1_state: str | None = None
    crv1_username: str | None = None
    crv1_text: str | None = None
    crv1_echo: bool = False


def parse_need(payload: str) -> PasswordRequest | None:
    m = NEED_RE.match(payload)
    if not m:
        return None
    kind, what, sc_flags, sc_text = m.groups()
    req = PasswordRequest(kind=kind, need_username=(what == "username/password"))
    if sc_flags is not None:
        req.static_challenge = sc_text
        req.challenge_echo = bool(int(sc_flags) & 1)
    return req


def parse_crv1(text: str):
    """Return (flags, state_id, username, challenge_text) or None."""
    m = CRV1_RE.match(text or "")
    if not m:
        return None
    flags, state_id, user_b64, challenge = m.groups()
    return flags, state_id, b64decode(user_b64), challenge


def credential_commands(req: PasswordRequest, username: str, password: str,
                        response: str = "") -> list[str]:
    """Build the management commands that answer a password request."""
    cmds = []
    if req.crv1_state is not None:
        user = req.crv1_username or username
        cmds.append(f"username {quote(req.kind)} {quote(user)}")
        cmds.append(f"password {quote(req.kind)} {quote(f'CRV1::{req.crv1_state}::{response}')}")
        return cmds
    if req.need_username:
        cmds.append(f"username {quote(req.kind)} {quote(username)}")
    if req.static_challenge is not None:
        password = f"SCRV1:{b64(password)}:{b64(response)}"
    cmds.append(f"password {quote(req.kind)} {quote(password)}")
    return cmds


def parse_infomsg(payload: str):
    """Recognise SSO / challenge INFOMSG payloads.

    Returns ("url", url) | ("crtext", (echo, text)) | None.
    """
    if payload.startswith("OPEN_URL:"):
        return "url", payload[len("OPEN_URL:"):]
    if payload.startswith("WEB_AUTH:"):
        rest = payload[len("WEB_AUTH:"):]
        if rest.startswith(("http://", "https://")):   # tolerate "WEB_AUTH:url"
            return "url", rest
        _flags, _, url = rest.partition(":")
        return "url", url
    if payload.startswith("CR_TEXT:"):
        rest = payload[len("CR_TEXT:"):]
        flags, _, text = rest.partition(":")
        return "crtext", ("E" in flags.split(","), text)
    return None
