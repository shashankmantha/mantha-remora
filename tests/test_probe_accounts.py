"""The accounts probe: UID 0, password status and hash schemes, and what a non-root scan misses.

`ubuntu-26.04` is hand-written to look like a cloud image; replace it with a copy from
the lab VM, with the hash changed. `seeded-accounts` has one of each planted problem.
Every hash in the fixtures is fake.
"""

from __future__ import annotations

import json
from typing import Any

import jsonschema
import pytest

from fakes import FakeTransport, machine, os_release
from remora.probes.accounts import (
    PASSWD,
    SHADOW,
    AccountsProbe,
    Password,
    classify,
    parse_passwd,
    parse_shadow,
)
from remora.probes.base import NotChecked, ProbeContext
from remora.scan import run_scan
from remora.snapshot import AccountsFacts, Confidence, ProbeStatus, dumps, json_schema, loads
from remora.transport import TargetLost, TransportError

ROOT_LINE = b"root:x:0:0:root:/root:/bin/bash\n"


def fake(name: str, shadow: bytes | TransportError | None = b"keep") -> FakeTransport:
    """A fixture machine. `shadow` replaces /etc/shadow; None makes it unreadable."""
    files, commands = machine(name)
    if shadow is None:
        del files[SHADOW]
    elif shadow != b"keep":
        files[SHADOW] = shadow
    return FakeTransport(files, commands=commands)


def collect(transport: FakeTransport) -> AccountsFacts:
    return AccountsProbe().collect(ProbeContext(transport=transport, sections={}))


def plain(facts: AccountsFacts, field: str) -> dict[str, str]:
    return {name: fact.value for name, fact in getattr(facts, field).items()}


# One password field.


@pytest.mark.parametrize(
    ("field", "expected"),
    [
        ("", Password("empty")),
        ("*", Password("locked")),
        ("!", Password("locked")),
        ("!!", Password("locked")),
        ("!*", Password("locked")),
        ("*LK*", Password("locked")),
        ("$y$j9T$salt$hash", Password("set", "yescrypt")),
        ("$gy$j9T$salt$hash", Password("set", "gost-yescrypt")),
        ("$7$salt$hash", Password("set", "scrypt")),
        ("$2b$12$hash", Password("set", "bcrypt")),
        ("$6$rounds=5000$salt$hash", Password("set", "sha512crypt")),
        ("$5$salt$hash", Password("set", "sha256crypt")),
        ("$sha1$1$salt$hash", Password("set", "sha1crypt")),
        ("$md5,rounds=1$salt$hash", Password("set", "sunmd5")),
        ("$1$salt$hash", Password("set", "md5crypt")),
        ("$3$$hash", Password("set", "nt")),
        ("$new$salt$hash", Password("set", "unknown")),
        ("ab.CD/0123456", Password("set", "descrypt")),
        ("_J9..ab.CD/012345678", Password("set", "bsdicrypt")),
        ("!$6$salt$hash", Password("locked", "sha512crypt")),
        ("!!$1$salt$hash", Password("locked", "md5crypt")),
    ],
)
def test_classify(field: str, expected: Password) -> None:
    assert classify(field) == expected


# Lines, read the way glibc reads them.


def test_passwd_lines_that_are_not_accounts_are_counted_not_lost() -> None:
    text = (
        "# comment\n"
        "\n"
        "root:x:0:0:root:/root:/bin/bash\n"
        "short:x:5\n"
        "word:x:zero:0::/:/bin/sh\n"
        ":x:0:0::/:/bin/sh\n"
        "+::::::\n"
        "  minimal::00:0\n"
    )
    entries, unparsed = parse_passwd(text)
    assert [entry.account.name for entry in entries] == ["root", "minimal"]
    assert entries[1].account.uid == 0  # `00` is root to glibc too
    assert entries[1].account.shell == ""
    assert unparsed == [4, 5, 6, 7]


def test_shadow_first_line_for_a_name_wins() -> None:
    passwords, unparsed = parse_shadow("a:*:1\na::1\nnocolon\n+:::\n")
    assert passwords == {"a": Password("locked")}
    assert unparsed == [3, 4]


# As root.


def test_ubuntu_as_root() -> None:
    facts = collect(fake("ubuntu-26.04"))
    assert facts.uid0.value == ("root",)
    assert facts.empty_passwords.value == ()
    assert facts.unknown_passwords.value == ()
    assert facts.unread.value == ()
    assert facts.unparsed.value == ()
    assert plain(facts, "hash_schemes") == {"ubuntu": "yescrypt"}
    assert facts.passwords["root"].value == "locked"
    assert facts.passwords["ubuntu"].value == "set"
    ubuntu = facts.accounts.value[-1]
    assert (ubuntu.uid, ubuntu.gid, ubuntu.home) == (1000, 1000, "/home/ubuntu")
    assert ubuntu.shell == "/bin/bash"


def test_seeded_problems_as_root() -> None:
    facts = collect(fake("seeded-accounts"))
    assert facts.uid0.value == ("root", "toor")
    assert facts.empty_passwords.value == ("guest", "inline")
    assert plain(facts, "passwords") == {
        "root": "set",
        "daemon": "locked",
        "toor": "set",
        "guest": "empty",
        "oldmd5": "set",
        "olddes": "set",
        "parked": "locked",
        "inline": "empty",
        "orphan": "missing",
    }
    assert plain(facts, "hash_schemes") == {
        "root": "sha512crypt",
        "toor": "yescrypt",
        "oldmd5": "md5crypt",
        "olddes": "descrypt",
        "parked": "sha512crypt",
    }


def test_provenance() -> None:
    facts = collect(fake("seeded-accounts"))
    assert facts.accounts.confidence is Confidence.OBSERVED
    assert facts.accounts.source.location == PASSWD
    assert facts.uid0.confidence is Confidence.DERIVED
    assert facts.passwords["guest"].source.location == SHADOW
    assert facts.passwords["inline"].source.location == PASSWD


# Not as root.


@pytest.mark.parametrize("shadow", [None, TransportError("/etc/shadow is larger than 1 bytes")])
def test_unreadable_shadow_is_a_gap_never_a_pass(shadow: TransportError | None) -> None:
    facts = collect(fake("seeded-accounts", shadow))
    assert facts.unread.value == (SHADOW,)
    assert facts.uid0.value == ("root", "toor")  # still known: it comes from passwd
    # `inline` has its empty password in passwd itself, so any scan can see it.
    assert facts.empty_passwords.value == ("inline",)
    assert plain(facts, "passwords") == {"inline": "empty"}
    assert "guest" in facts.unknown_passwords.value
    assert len(facts.unknown_passwords.value) == len(facts.accounts.value) - 1


def test_empty_shadow_file_is_read_not_unread() -> None:
    facts = collect(fake("ubuntu-26.04", b""))
    assert facts.unread.value == ()
    assert set(plain(facts, "passwords").values()) == {"missing"}


def test_repeated_name_uses_the_first_line_but_every_uid0_counts() -> None:
    passwd = ROOT_LINE + b"bob:*:1000:1000::/:/bin/sh\nbob::0:0::/:/bin/sh\n"
    facts = collect(FakeTransport({PASSWD: passwd, SHADOW: b"root:*:1\n"}))
    assert facts.uid0.value == ("root", "bob")
    assert facts.passwords["bob"].value == "locked"
    assert len(facts.accounts.value) == 3


# Not checked.


@pytest.mark.parametrize(
    ("files", "reason"),
    [
        ({}, "no readable /etc/passwd"),
        ({PASSWD: b"# nothing here\n"}, "no accounts in /etc/passwd"),
    ],
)
def test_without_accounts_it_is_not_checked(files: dict[str, bytes], reason: str) -> None:
    with pytest.raises(NotChecked, match=reason):
        collect(FakeTransport(files))


def test_lost_connection_while_reading_shadow_propagates() -> None:
    with pytest.raises(TargetLost):
        collect(fake("ubuntu-26.04", TargetLost("connection lost")))


def test_probe_runs_no_commands() -> None:
    transport = fake("ubuntu-26.04")
    collect(transport)
    assert transport.ran == []


# Through the runner to a snapshot.


@pytest.mark.parametrize("shadow", [b"keep", None])
def test_snapshot_validates_round_trips_and_holds_no_hash(shadow: bytes | None) -> None:
    transport = fake("seeded-accounts", shadow)
    snapshot = run_scan(transport)
    assert snapshot.probes["accounts"].status is ProbeStatus.OK
    text = dumps(snapshot)
    data: dict[str, Any] = json.loads(text)
    jsonschema.Draft202012Validator(json_schema()).validate(data)
    assert loads(text) == snapshot
    assert "NotARealHash" not in text
    assert "FAKEsalt" not in text
    assert "second root" not in text  # the comment field is not collected


def test_snapshot_records_accounts_not_checked() -> None:
    snapshot = run_scan(FakeTransport({"/etc/os-release": os_release("debian-13")}))
    assert snapshot.accounts is None
    assert snapshot.probes["accounts"].reason == "no readable /etc/passwd"
