"""Local accounts: who exists, who is root, and what kind of password each one has.

Two files are read, the way pam_unix reads them:

- `/etc/passwd` lists the accounts. It is world-readable, so every scan gets it.
- `/etc/shadow` holds the password fields. Only root (and group `shadow`) can read
  it. An account whose passwd field is `x` has its password there. Any other passwd
  field is the password field itself, an old layout that still works.

A scan that cannot read `/etc/shadow` still reports the accounts. The file is listed
in `unread`, and every account whose password it could not see is listed in
`unknown_passwords`. An empty `empty_passwords` is a pass only when
`unknown_passwords` is empty too.

Password hashes never leave this module's parsers. Each password field is reduced to
a status and a scheme name as its line is read, so no hash can reach a snapshot, the
screen, or an error message.

Only local files are read. Accounts from LDAP, SSSD or NIS are not seen, and NIS
`+`/`-` lines are listed in `unparsed`. Whether PAM accepts an empty password
(`nullok`) is not checked either.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime

from remora.probes.base import NotChecked, Probe, ProbeContext
from remora.snapshot import (
    Account,
    AccountListFact,
    AccountsFacts,
    Confidence,
    Source,
    StrFact,
    StrListFact,
    now,
)
from remora.transport import TargetLost, Transport, TransportError

PASSWD = "/etc/passwd"  # noqa: S105  (a path, not a password)
SHADOW = "/etc/shadow"

# What `Password.status` can be.
SET = "set"
EMPTY = "empty"
LOCKED = "locked"
MISSING = "missing"

UNKNOWN_SCHEME = "unknown"

# crypt(5) prefixes, and the names crypt(5) gives them.
_SCHEMES: tuple[tuple[str, str], ...] = (
    ("$y$", "yescrypt"),
    ("$gy$", "gost-yescrypt"),
    ("$7$", "scrypt"),
    ("$2a$", "bcrypt"),
    ("$2b$", "bcrypt"),
    ("$2x$", "bcrypt"),
    ("$2y$", "bcrypt"),
    ("$6$", "sha512crypt"),
    ("$5$", "sha256crypt"),
    ("$sha1$", "sha1crypt"),
    ("$md5", "sunmd5"),
    ("$1$", "md5crypt"),
    ("$3$", "nt"),
)
# The two old schemes with no `$` prefix are recognized by shape.
_DESCRYPT = re.compile(r"[./0-9A-Za-z]{13}")
_BSDICRYPT = re.compile(r"_[./0-9A-Za-z]{19}")

# What glibc accepts as a UID or GID, less the signs nobody writes. A line with
# anything else goes in `unparsed`, not silently away.
_ID = re.compile(r"[ \t]*[0-9]+")


@dataclass(frozen=True, slots=True)
class Password:
    """What a password field says, without the field itself.

    `scheme` is set whenever the field holds a hash, even on a locked account:
    `usermod -L` puts `!` in front of the hash, and `usermod -U` brings it back.
    """

    status: str
    scheme: str | None = None


@dataclass(frozen=True, slots=True)
class PasswdEntry:
    """One account line. `password` is None when the password is in /etc/shadow."""

    account: Account
    password: Password | None


def hash_scheme(text: str) -> str | None:
    """Name the crypt scheme of a hash, or None if the text is not a hash at all."""
    for prefix, name in _SCHEMES:
        if text.startswith(prefix):
            return name
    if text.startswith("$"):
        return UNKNOWN_SCHEME
    if _DESCRYPT.fullmatch(text):
        return "descrypt"
    if _BSDICRYPT.fullmatch(text):
        return "bsdicrypt"
    return None


def classify(field: str) -> Password:
    """Reduce a password field to its status and scheme.

    Empty means no password is needed. A hash means one is set. Everything else
    (`*`, `!`, `!!`, `!` before a hash) is something no password can match: locked.
    """
    if not field:
        return Password(EMPTY)
    scheme = hash_scheme(field)
    if scheme is not None:
        return Password(SET, scheme)
    return Password(LOCKED, hash_scheme(field.lstrip("!*")))


def _lines(text: str) -> list[tuple[int, str]]:
    """Numbered lines that hold something. glibc skips blank lines and `#` comments."""
    # Split on "\n" only: splitlines() also breaks on characters glibc keeps in a field.
    numbered = ((n, raw.lstrip()) for n, raw in enumerate(text.split("\n"), start=1))
    return [(n, line) for n, line in numbered if line and not line.startswith("#")]


def parse_passwd(text: str) -> tuple[list[PasswdEntry], list[int]]:
    """Parse passwd text into entries, plus the line numbers that are not accounts.

    Like glibc, the fields after the GID may be missing.
    """
    entries: list[PasswdEntry] = []
    unparsed: list[int] = []
    for number, line in _lines(text):
        fields = line.split(":", 6)
        if (
            len(fields) < 4
            or not fields[0]
            or fields[0][0] in "+-"
            or not _ID.fullmatch(fields[2])
            or not _ID.fullmatch(fields[3])
        ):
            unparsed.append(number)
            continue
        fields += [""] * (7 - len(fields))
        name, password, uid, gid, _, home, shell = fields
        shadowed = password in ("x", f"##{name}")
        entries.append(
            PasswdEntry(
                account=Account(name=name, uid=int(uid), gid=int(gid), home=home, shell=shell),
                password=None if shadowed else classify(password),
            )
        )
    return entries, unparsed


def parse_shadow(text: str) -> tuple[dict[str, Password], list[int]]:
    """Parse shadow text into passwords by account name, plus lines that are not entries.

    The first line for a name wins, as it does for a login.
    """
    passwords: dict[str, Password] = {}
    unparsed: list[int] = []
    for number, line in _lines(text):
        fields = line.split(":")
        if len(fields) < 2 or not fields[0] or fields[0][0] in "+-":
            unparsed.append(number)
            continue
        passwords.setdefault(fields[0], classify(fields[1]))
    return passwords, unparsed


def read_shadow(transport: Transport) -> str | None:
    """The shadow file's text, or None if it is missing or unreadable."""
    try:
        data = transport.read_file(SHADOW)
    except TargetLost:
        raise
    except TransportError:
        return None
    return None if data is None else data.decode("utf-8", errors="replace")


def accounts_facts(
    passwd_text: str, shadow_text: str | None, collected_at: datetime
) -> AccountsFacts:
    """Build the `accounts` section. `shadow_text` is None when it could not be read."""
    entries, bad_passwd = parse_passwd(passwd_text)
    if not entries:
        raise NotChecked(f"no accounts in {PASSWD}")
    shadow, bad_shadow = parse_shadow(shadow_text or "")
    passwd_file = Source(kind="file", location=PASSWD)
    shadow_file = Source(kind="file", location=SHADOW)

    passwords: dict[str, StrFact] = {}
    schemes: dict[str, StrFact] = {}
    unknown: list[str] = []
    seen: set[str] = set()
    for entry in entries:
        name = entry.account.name
        if name in seen:  # a login by name finds the first line only
            continue
        seen.add(name)
        password, source = entry.password, passwd_file
        if password is None:
            if shadow_text is None:
                unknown.append(name)
                continue
            password, source = shadow.get(name, Password(MISSING)), shadow_file
        passwords[name] = _derived_str(password.status, source, collected_at)
        if password.scheme is not None:
            schemes[name] = _derived_str(password.scheme, source, collected_at)

    def names(values: list[str], source: Source, confidence: Confidence) -> StrListFact:
        return StrListFact(
            value=tuple(values), source=source, confidence=confidence, collected_at=collected_at
        )

    observed, derived = Confidence.OBSERVED, Confidence.DERIVED
    return AccountsFacts(
        accounts=AccountListFact(
            value=tuple(entry.account for entry in entries),
            source=passwd_file,
            confidence=observed,
            collected_at=collected_at,
        ),
        uid0=names(
            [entry.account.name for entry in entries if entry.account.uid == 0],
            passwd_file,
            derived,
        ),
        passwords=passwords,
        hash_schemes=schemes,
        empty_passwords=names(
            [name for name, fact in passwords.items() if fact.value == EMPTY],
            passwd_file if shadow_text is None else shadow_file,
            derived,
        ),
        unknown_passwords=names(unknown, passwd_file, derived),
        unread=names([SHADOW] if shadow_text is None else [], shadow_file, observed),
        unparsed=names(
            [f"{PASSWD}:{n}" for n in bad_passwd] + [f"{SHADOW}:{n}" for n in bad_shadow],
            passwd_file,
            observed,
        ),
    )


def _derived_str(value: str, source: Source, collected_at: datetime) -> StrFact:
    return StrFact(
        value=value, source=source, confidence=Confidence.DERIVED, collected_at=collected_at
    )


class AccountsProbe(Probe):
    """The registered accounts probe: fills the snapshot's `accounts` section."""

    name = "accounts"
    section = AccountsFacts

    def collect(self, ctx: ProbeContext) -> AccountsFacts:
        data = ctx.transport.read_file(PASSWD)
        if data is None:
            raise NotChecked(f"no readable {PASSWD}")
        shadow = read_shadow(ctx.transport)
        return accounts_facts(data.decode("utf-8", errors="replace"), shadow, now())
