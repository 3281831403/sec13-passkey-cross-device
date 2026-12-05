"""Cross device passkey handoff inspection.

A handoff session is created on one device and completed on another through a
one time link token.  The session names itself, carries the link token, the
relying party origin, the ceremony, the accepted transports, a lifetime in
seconds, an issue instant, the device key and up to three allowed credential
identifiers.  The link digest covers every field of that list.  The session is
valid from issue time until the lifetime elapses, exactly one device may be
bound to it, and a create ceremony may not bring an allow list.  Each link token
may be consumed once.  A completion walks handoff, window, binding, ceremony and
complete.
"""

from __future__ import annotations

import datetime
import hashlib
import re

ERROR = "invalid handoff session"
STAGES = ("handoff", "window", "binding", "ceremony", "complete")
CEREMONIES = ("get", "create")
TRANSPORTS = ("hybrid", "internal", "usb", "nfc")
MIN_TTL = 30
MAX_TTL = 300
SKEW = 30
MAX_ALLOW = 3
SESSION_PATTERN = re.compile(r"sess-[0-9a-f]{6,12}")
TOKEN_PATTERN = re.compile(r"[A-Za-z0-9_-]{32,64}")
DEVICE_PATTERN = re.compile(r"dev-[0-9a-f]{8,16}")
CREDENTIAL_PATTERN = re.compile(r"cred-[a-z0-9]{2,12}")
UTC_PATTERN = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
REQUIRED = (
    "session",
    "qrToken",
    "origin",
    "ceremony",
    "transports",
    "ttl",
    "issuedAt",
    "deviceKey",
)


def _text(value, limit):
    try:
        text = str(value).encode("ascii").decode("ascii")
    except UnicodeEncodeError as exc:
        raise ValueError(ERROR) from exc
    if not 1 <= len(text) <= limit:
        raise ValueError(ERROR)
    return text


def _utc(value):
    text = _text(value, 32)
    if not UTC_PATTERN.fullmatch(text):
        raise ValueError(ERROR)
    try:
        return datetime.datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError as exc:
        raise ValueError(ERROR) from exc


def _origin(value):
    text = _text(value, 200)
    if not text.startswith("https://") or len(text) < 12:
        raise ValueError(ERROR)
    if any(ch in text for ch in "?#,| "):
        raise ValueError(ERROR)
    return text


def _transport_list(value):
    parts = _text(value, 40).split(",")
    if not 1 <= len(parts) <= 4:
        raise ValueError(ERROR)
    seen = []
    for part in parts:
        if part not in TRANSPORTS:
            raise ValueError(ERROR)
        if part in seen:
            raise ValueError(ERROR)
        seen.append(part)
    return tuple(seen)


def parse_handoff(text):
    """Read one handoff session."""
    lines = _text(text, 6000).split("\n")
    if lines and lines[-1] == "":
        lines.pop()
    fields = {}
    allow = []
    for line in lines:
        if not line or line != line.strip() or "=" not in line:
            raise ValueError(ERROR)
        key, _, value = line.partition("=")
        if key in REQUIRED:
            if key in fields:
                raise ValueError(ERROR)
            fields[key] = value
        elif key == "allow":
            allow.append(value)
        else:
            raise ValueError(ERROR)
    if set(fields) != set(REQUIRED):
        raise ValueError(ERROR)
    if not SESSION_PATTERN.fullmatch(fields["session"]):
        raise ValueError(ERROR)
    if not TOKEN_PATTERN.fullmatch(fields["qrToken"]):
        raise ValueError(ERROR)
    if not DEVICE_PATTERN.fullmatch(fields["deviceKey"]):
        raise ValueError(ERROR)
    if fields["ceremony"] not in CEREMONIES:
        raise ValueError(ERROR)
    if not fields["ttl"].isdigit() or not MIN_TTL <= int(fields["ttl"]) <= MAX_TTL:
        raise ValueError(ERROR)
    _utc(fields["issuedAt"])
    if len(allow) > MAX_ALLOW:
        raise ValueError(ERROR)
    cleaned = []
    for item in allow:
        if not CREDENTIAL_PATTERN.fullmatch(item):
            raise ValueError(ERROR)
        if item in cleaned:
            raise ValueError(ERROR)
        cleaned.append(item)
    return {
        "session": fields["session"],
        "qrToken": fields["qrToken"],
        "origin": _origin(fields["origin"]),
        "ceremony": fields["ceremony"],
        "transports": _transport_list(fields["transports"]),
        "ttl": int(fields["ttl"]),
        "issuedAt": fields["issuedAt"],
        "deviceKey": fields["deviceKey"],
        "allowIds": tuple(cleaned),
    }


def handoff_canonical(session):
    """Render the text the link digest covers."""
    parts = [
        session["session"],
        session["qrToken"],
        session["origin"],
        session["ceremony"],
        "".join(sorted(session["transports"])),
        str(session["ttl"]),
        session["issuedAt"],
        session["deviceKey"],
        ",".join(session["allowIds"]),
    ]
    return "|".join(parts)


def link_digest(session):
    """Digest the canonical handoff text."""
    material = handoff_canonical(session).encode("ascii")
    return hashlib.sha256(b"passkey-handoff:" + material).hexdigest()[:24]


def check_window(session, now):
    """Place one instant inside the handoff lifetime."""
    result = {"state": "rejected", "reason": ""}
    try:
        moment = _utc(str(now))
        issued = _utc(session["issuedAt"])
    except (TypeError, ValueError):
        result["reason"] = "malformed_clock"
        return result
    deadline = issued + datetime.timedelta(seconds=session["ttl"])
    if moment < issued - datetime.timedelta(seconds=SKEW):
        result["reason"] = "handoff_not_yet_valid"
        return result
    if moment >= deadline:
        result["reason"] = "handoff_expired"
        return result
    result["state"] = "ok"
    return result


def bind_device(session, devices):
    """Tie the session to exactly one device."""
    result = {"state": "rejected", "reason": "", "binding": ""}
    if not isinstance(devices, dict):
        result["reason"] = "malformed_devices"
        return result
    bound = devices.get(session["session"])
    if not isinstance(bound, (list, tuple)) or not bound:
        result["reason"] = "unbound_session"
        return result
    if len(bound) != 1 or bound[0] != session["deviceKey"]:
        result["reason"] = "foreign_device"
        return result
    result.update(state="ok", binding=session["deviceKey"])
    return result


def select_ceremony(session):
    """Decide between an allow list and a discoverable ceremony."""
    result = {"state": "rejected", "reason": "", "mode": ""}
    if session["ceremony"] == "create" and len(session["allowIds"]) > 0:
        result["reason"] = "create_with_allow_list"
        return result
    if len(session["allowIds"]) > 0:
        result["mode"] = "allow-list"
    else:
        result["mode"] = "discoverable"
    result["state"] = "ok"
    return result


def consume_token(session, used=()):
    """Spend the one time link token."""
    result = {"state": "rejected", "reason": "", "used": ()}
    prior = tuple(sorted({str(item) for item in (used or ())}))
    if session["qrToken"] in prior:
        result["reason"] = "token_replayed"
        result["used"] = prior
        return result
    result.update(state="ok", used=tuple(sorted(set(prior) | {session["qrToken"]})))
    return result


def _reject(result, stage, reason):
    result["state"] = "rejected"
    result["stage"] = STAGES[max(0, STAGES.index(stage) - 1)]
    result["reason"] = reason
    result["stages"] = list(STAGES[: STAGES.index(stage)])
    result["session"] = ""
    return result


def complete_handoff(text, used, devices, now):
    """Walk handoff, window, binding, ceremony and complete."""
    result = {
        "state": "rejected",
        "stage": "handoff",
        "reason": "",
        "stages": [],
        "session": "",
        "digest": "",
        "mode": "",
        "binding": "",
        "used": tuple(),
    }
    try:
        session = parse_handoff(text)
    except (TypeError, ValueError):
        return _reject(result, "handoff", "malformed_handoff")
    window = check_window(session, now)
    if window["state"] != "ok":
        return _reject(result, "window", window["reason"])
    binding = bind_device(session, devices)
    if binding["state"] != "ok":
        return _reject(result, "binding", binding["reason"])
    ceremony = select_ceremony(session)
    if ceremony["state"] != "ok":
        return _reject(result, "ceremony", ceremony["reason"])
    token = consume_token(session, used)
    if token["state"] != "ok":
        result.update(
            state="rejected",
            stage="complete",
            reason=token["reason"],
            stages=list(STAGES),
            used=token["used"],
        )
        return result
    result.update(
        state="accepted",
        stage="complete",
        stages=list(STAGES),
        session=session["session"],
        digest=link_digest(session),
        mode=ceremony["mode"],
        binding=binding["binding"],
        used=token["used"],
    )
    return result
