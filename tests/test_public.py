"""Public smoke tests for cross device passkey handoff."""

from __future__ import annotations

import pytest

from passkeyx import (
    STAGES,
    bind_device,
    check_window,
    complete_handoff,
    consume_token,
    handoff_canonical,
    link_digest,
    parse_handoff,
    select_ceremony,
)

DOC = (
    "session=sess-0a1b2c\n"
    "qrToken=Qr0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c\n"
    "origin=https://rp.example.org\n"
    "ceremony=get\n"
    "transports=hybrid,internal\n"
    "ttl=120\n"
    "issuedAt=2026-12-01T00:00:00Z\n"
    "deviceKey=dev-0a1b2c3d\n"
    "allow=cred-a1\n"
)
DEVICES = {"sess-0a1b2c": ["dev-0a1b2c3d"]}


def _doc(**over):
    fields = {
        "session": "sess-0a1b2c",
        "qrToken": "Qr0a1b2c3d4e5f6a7b8c9d0e1f2a3b4c",
        "origin": "https://rp.example.org",
        "ceremony": "get",
        "transports": "hybrid,internal",
        "ttl": "120",
        "issuedAt": "2026-12-01T00:00:00Z",
        "deviceKey": "dev-0a1b2c3d",
    }
    allow = over.pop("allow", ("cred-a1",))
    fields.update(over)
    lines = ["%s=%s" % (key, fields[key]) for key in (
        "session", "qrToken", "origin", "ceremony", "transports",
        "ttl", "issuedAt", "deviceKey")]
    lines.extend("allow=" + item for item in allow)
    return "\n".join(lines) + "\n"


def test_handoff_shape_and_device_anchor() -> None:
    session = parse_handoff(DOC)
    assert session["session"] == "sess-0a1b2c"
    assert session["ttl"] == 120
    assert session["allowIds"] == ("cred-a1",)
    assert session["transports"] == ("hybrid", "internal")
    with pytest.raises(ValueError):
        parse_handoff(_doc(ttl="29"))
    with pytest.raises(ValueError):
        parse_handoff(_doc(ttl="301"))
    with pytest.raises(ValueError):
        parse_handoff(_doc(qrToken="short"))
    with pytest.raises(ValueError):
        parse_handoff(_doc(ceremony="register"))
    with pytest.raises(ValueError):
        parse_handoff(_doc(allow=("cred-a1", "cred-a1")))
    with pytest.raises(ValueError):
        parse_handoff(_doc(allow=("cred-a1", "cred-b2", "cred-c3", "cred-d4")))
    assert bind_device(session, DEVICES)["state"] == "ok"
    assert bind_device(session, {"sess-0a1b2c": ["dev-0a1b2c3d", "dev-ffff9999"]})[
        "reason"
    ] == "foreign_device"


def test_window_uses_seconds_and_excludes_deadline() -> None:
    session = parse_handoff(DOC)
    assert check_window(session, "2026-12-01T00:00:00Z")["state"] == "ok"
    assert check_window(session, "2026-12-01T00:01:59Z")["state"] == "ok"
    assert check_window(session, "2026-12-01T00:02:00Z")["reason"] == "handoff_expired"
    assert check_window(session, "2026-12-01T00:02:30Z")["reason"] == "handoff_expired"
    assert check_window(session, "2026-11-30T23:59:29Z")["reason"] == "handoff_not_yet_valid"
    assert check_window(session, "2026-11-30T23:59:30Z")["state"] == "ok"
    assert check_window(session, "not-a-clock")["reason"] == "malformed_clock"


def test_link_digest_covers_the_link_token() -> None:
    session = parse_handoff(DOC)
    mark = link_digest(session)
    assert len(mark) == 24
    assert all(ch in "0123456789abcdef" for ch in mark)
    other_token = parse_handoff(_doc(qrToken="Qrffffffffffffffffffffffffffffffff"))
    assert handoff_canonical(other_token) != handoff_canonical(session)
    assert link_digest(other_token) != mark
    swapped = parse_handoff(_doc(transports="internal,hybrid"))
    assert link_digest(swapped) == mark
    other_session = parse_handoff(_doc(session="sess-0a1b2d"))
    assert link_digest(other_session) != mark


def test_device_binding_is_single_and_exact() -> None:
    session = parse_handoff(DOC)
    assert bind_device(session, DEVICES)["binding"] == "dev-0a1b2c3d"
    assert bind_device(session, {})["reason"] == "unbound_session"
    similar = parse_handoff(_doc(deviceKey="dev-0a1b2c3d"))
    assert bind_device(similar, {"sess-0a1b2c": ["dev-0a1b9999"]})["reason"] == (
        "foreign_device"
    )
    assert bind_device(session, {"sess-0a1b2c": ["dev-0a1b2c3d", "dev-ffff9999"]})[
        "reason"
    ] == "foreign_device"
    assert bind_device(session, {"sess-0a1b2c": ["dev-ffff9999"]})["reason"] == (
        "foreign_device"
    )
    assert bind_device(session, {"sess-zzz": ["dev-0a1b2c3d"]})["reason"] == "unbound_session"


def test_ceremony_replay_and_full_walk() -> None:
    session = parse_handoff(DOC)
    assert select_ceremony(session)["mode"] == "allow-list"
    empty = parse_handoff(_doc(allow=()))
    assert select_ceremony(empty)["mode"] == "discoverable"
    creation = parse_handoff(_doc(ceremony="create", allow=("cred-a1",)))
    assert select_ceremony(creation)["reason"] == "create_with_allow_list"
    assert consume_token(session, ())["used"] == (session["qrToken"],)
    assert consume_token(session, (session["qrToken"],))["reason"] == "token_replayed"
    accepted = complete_handoff(DOC, (), DEVICES, "2026-12-01T00:01:00Z")
    assert accepted["state"] == "accepted"
    assert accepted["stage"] == "complete"
    assert accepted["stages"] == list(STAGES)
    assert accepted["mode"] == "allow-list"
    assert accepted["binding"] == "dev-0a1b2c3d"
    assert accepted["digest"] == link_digest(session)
    assert accepted["used"] == (session["qrToken"],)
    replay = complete_handoff(DOC, accepted["used"], DEVICES, "2026-12-01T00:01:00Z")
    assert replay["stage"] == "complete"
    assert replay["reason"] == "token_replayed"
    assert replay["stages"] == ["handoff", "window", "binding", "ceremony", "complete"]
    assert replay["session"] == ""
    assert replay["digest"] == ""
    assert replay["mode"] == ""