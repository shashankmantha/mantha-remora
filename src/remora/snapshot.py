"""The snapshot: everything one scan learned about one target, as versioned JSON.

The snapshot is remora's contract with everything downstream. Rules read it,
reports render it, and Mantha Atoll pins it. So it is versioned (`schema_version`),
and every fact in it says where it came from, when it was read and how sure remora
is of it. A change to these models is a schema change and a remora release, never a
quiet edit: `tests/test_snapshot.py` compares the models against the checked-in
`schema/snapshot-v1.json` to catch that.

Until v0.1.0 is released, new optional sections are still added to v1, since no
released remora or Atoll reads it yet. From v0.1.0 on, v1 is frozen and any change
means v2.

Regenerate the checked-in schema after a deliberate change with:

    uv run python -m remora.snapshot > schema/snapshot-v1.json
"""

from __future__ import annotations

import json
from collections.abc import Mapping
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any, Literal

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

from remora import __version__

SCHEMA_VERSION: Literal[1] = 1
SCHEMA_ID = "https://github.com/shashankmantha/mantha-remora/schema/snapshot-v1.json"


class _Model(BaseModel):
    """Base for every snapshot model: immutable, and unknown keys are an error.

    Refusing unknown keys means a snapshot from a newer remora fails loudly here
    instead of being half-read.
    """

    model_config = ConfigDict(frozen=True, extra="forbid")


class Confidence(StrEnum):
    """How a fact's value was arrived at."""

    OBSERVED = "observed"
    """Read directly from the target. An absent optional key read from a file that
    exists is also observed: its value is None."""

    DERIVED = "derived"
    """Computed from observed facts by a fixed rule, such as the OS family from ID."""

    ASSUMED = "assumed"
    """The source was silent and a documented default was used, such as os-release(5)
    defaulting ID to `linux`. Rules should treat these as weaker than observed."""


class Source(_Model):
    """Where on the target a fact came from."""

    kind: Literal["file", "command"]
    location: str = Field(description="A file path, or the command line that was run.")


class Fact[T](_Model):
    """One value plus its provenance: source, collection time and confidence.

    Sections use the named subclasses below, never `Fact[...]` directly: a named
    class gets a stable name in the JSON Schema, where a parametrized generic gets
    one that changes with the Python version.
    """

    value: T
    source: Source
    collected_at: AwareDatetime
    confidence: Confidence


class StrFact(Fact[str]):
    pass


class OptionalStrFact(Fact[str | None]):
    pass


class StrListFact(Fact[tuple[str, ...]]):
    pass


class StrMapFact(Fact[dict[str, str]]):
    pass


class BoolFact(Fact[bool]):
    pass


class Account(_Model):
    """One line of /etc/passwd, without its password field or its comment field.

    The comment (GECOS) often holds a person's real name and phone number, which no
    check needs, so it is not collected.
    """

    name: str
    uid: int
    gid: int
    home: str
    shell: str = Field(description="Empty means the system default, /bin/sh.")


class AccountListFact(Fact[tuple[Account, ...]]):
    pass


class Package(_Model):
    """One package whose files are on the target."""

    name: str
    version: str
    architecture: str = Field(description="Such as `amd64`, or `all`.")
    source: str = Field(
        description="The source package it was built from. Security advisories use this name."
    )
    source_version: str
    status: str = Field(
        description=(
            "The package manager's own word. `installed` is the normal state; `unpacked`, "
            "`half-configured` and others mean an install or upgrade did not finish."
        )
    )
    held: bool = Field(description="True when upgrades skip this package.")


class PackageListFact(Fact[tuple[Package, ...]]):
    pass


class ProbeStatus(StrEnum):
    OK = "ok"
    NOT_CHECKED = "not_checked"


class ProbeOutcome(_Model):
    """Whether a probe produced its section. "Not checked" is never a pass."""

    status: ProbeStatus
    reason: str | None = Field(default=None, description="Why the probe could not check.")


class OSFacts(_Model):
    """The `os` section: the distribution, from os-release."""

    id: StrFact
    id_like: StrListFact
    name: StrFact
    pretty_name: StrFact
    version_id: OptionalStrFact
    version_codename: OptionalStrFact
    family: StrFact
    fields: StrMapFact = Field(description="Every key in the file, as parsed.")


class SSHFacts(_Model):
    """The `ssh` section: the OpenSSH server's settings, from `sshd -T` or its config files.

    Each setting is OBSERVED when `sshd -T` printed it, DERIVED when remora worked it
    out from the config files, and ASSUMED when the files were silent and OpenSSH's
    default was used. Neither way applies Match blocks; `match_blocks` lists them.
    """

    effective: BoolFact = Field(
        description="True when `settings` came from `sshd -T`, false when from the files."
    )
    effective_error: OptionalStrFact = Field(
        description="Why `sshd -T` could not be used, or null when it was."
    )
    settings: dict[str, StrListFact] = Field(
        description=(
            "Global settings by lowercase keyword. Each value holds one entry per line "
            "`sshd -T` prints, so `AllowUsers a b` is two entries."
        )
    )
    config_files: StrListFact = Field(
        description="Config files read, in the order sshd reads them."
    )
    unread: StrListFact = Field(
        description=(
            "Config files, or Include patterns, sshd would read but remora could not. "
            "Any of them could change a setting."
        )
    )
    match_blocks: StrListFact = Field(
        description="The criteria of each Match block. Their settings are not in `settings`."
    )


class AccountsFacts(_Model):
    """The `accounts` section: local accounts and the state of their passwords.

    Never holds a password hash, only the name of its scheme. Accounts whose password
    remora could not see are in `unknown_passwords`, and in neither `passwords` nor
    `empty_passwords`: a rule must not pass while that list has entries.
    """

    accounts: AccountListFact = Field(description="Every account in /etc/passwd, in file order.")
    uid0: StrListFact = Field(description="Names of accounts with UID 0. Each one is root.")
    passwords: dict[str, StrFact] = Field(
        description=(
            "Password status by account name: `set`, `empty` (no password needed), `locked` "
            "(no password can match), or `missing` (/etc/shadow has no line for it)."
        )
    )
    hash_schemes: dict[str, StrFact] = Field(
        description=(
            "crypt(5) scheme by account name, such as `yescrypt`, for each account with a "
            "hash, locked ones included. `unknown` is a hash remora does not recognize."
        )
    )
    empty_passwords: StrListFact = Field(description="Names of accounts whose status is `empty`.")
    unknown_passwords: StrListFact = Field(
        description="Names of accounts whose password is in a file remora could not read."
    )
    unread: StrListFact = Field(
        description="Account files that are missing or that remora could not read."
    )
    unparsed: StrListFact = Field(
        description="Lines that are not a local account, as `path:line`. NIS lines land here."
    )


class KernelFacts(_Model):
    """The `kernel` section: the running kernel, and the hardening sysctls in force.

    Every sysctl remora looks for is in exactly one of `sysctls`, `absent` and
    `unread`. A rule must not pass on one that is in `unread`.
    """

    release: StrFact = Field(description="What `uname -r` prints, such as `6.8.0-45-generic`.")
    version: OptionalStrFact = Field(
        description="What `uname -v` prints: the build number and date. Null if unreadable."
    )
    sysctls: dict[str, StrFact] = Field(
        description=(
            "Running values by dotted name, such as `kernel.kptr_restrict`, as text. "
            "Not what /etc/sysctl.d would set at the next boot."
        )
    )
    absent: StrListFact = Field(description="Sysctls this kernel does not have.")
    unread: StrListFact = Field(
        description="Sysctls remora could not read. Some are readable by root only."
    )


class PackagesFacts(_Model):
    """The `packages` section: what the distribution's package manager has installed.

    Software installed any other way (snap, flatpak, pip, containers, by hand) is not
    here, so a missing name does not prove the software is missing.
    """

    manager: StrFact = Field(description="Which package manager was asked, such as `dpkg`.")
    packages: PackageListFact = Field(
        description="Packages with files on disk. A name can repeat, once per architecture."
    )
    removed: StrListFact = Field(
        description="Names of removed packages whose config files are still there."
    )


class ServicesFacts(_Model):
    """The `services` section: systemd's services, sockets and timers, and which are enabled.

    All three are here because each can start a service: Ubuntu's SSH server has
    `ssh.service` disabled and `ssh.socket` enabled. This says what is set to start, not
    what is running now.
    """

    unit_files: dict[str, StrFact] = Field(
        description=(
            "systemd's state for each unit file by full name, such as `ssh.socket`: "
            "`enabled`, `disabled`, `static`, `masked`, `alias`, `generated` and others."
        )
    )
    enabled: StrListFact = Field(
        description=(
            "Names whose state is `enabled` or `enabled-runtime`. Other units can start too: "
            "`static` ones when another unit asks, `generated` ones from old init scripts."
        )
    )


class Snapshot(_Model):
    """Everything one scan learned about one target."""

    model_config = ConfigDict(
        frozen=True,
        extra="forbid",
        title="mantha-remora snapshot",
        json_schema_extra={"$id": SCHEMA_ID},
    )

    schema_version: Literal[1] = SCHEMA_VERSION
    remora_version: str
    target: str = Field(description="`local` or `ssh://user@host:port`.")
    started_at: AwareDatetime
    finished_at: AwareDatetime
    probes: dict[str, ProbeOutcome] = Field(
        description="Every probe that ran, keyed by section name, and whether it checked."
    )
    os: OSFacts | None = None
    ssh: SSHFacts | None = None
    accounts: AccountsFacts | None = None
    kernel: KernelFacts | None = None
    packages: PackagesFacts | None = None
    services: ServicesFacts | None = None


# Every Snapshot field that is not one of these is a probe's section.
_HEADER_FIELDS = frozenset(
    {"schema_version", "remora_version", "target", "started_at", "finished_at", "probes"}
)
SECTION_NAMES: frozenset[str] = frozenset(Snapshot.model_fields) - _HEADER_FIELDS


def now() -> datetime:
    """The current time in UTC. Every timestamp in a snapshot comes from here."""
    return datetime.now(UTC)


def new_snapshot(
    target: str,
    *,
    started_at: datetime,
    finished_at: datetime,
    probes: Mapping[str, ProbeOutcome],
    sections: Mapping[str, BaseModel],
) -> Snapshot:
    """Build a snapshot stamped with this remora's version.

    `probes` and `sections` are keyed by section name. A section must be present
    exactly when its probe's outcome is `ok`, so a missing section always has a
    reason; anything else is a bug in the caller and raises ValueError.
    """
    unknown = (probes.keys() | sections.keys()) - SECTION_NAMES
    if unknown:
        raise ValueError(f"no snapshot section named {', '.join(sorted(unknown))}")
    disagree = sorted(
        name
        for name in probes.keys() | sections.keys()
        if (name in probes and probes[name].status is ProbeStatus.OK) != (name in sections)
    )
    if disagree:
        raise ValueError(f"section and probe outcome disagree for {', '.join(disagree)}")
    return Snapshot.model_validate(
        {
            "remora_version": __version__,
            "target": target,
            "started_at": started_at,
            "finished_at": finished_at,
            "probes": dict(probes),
            **sections,
        }
    )


def dumps(snapshot: Snapshot) -> str:
    """Serialize a snapshot to JSON text, ending in a newline."""
    return snapshot.model_dump_json(indent=2) + "\n"


def loads(text: str | bytes) -> Snapshot:
    """Parse and validate snapshot JSON. Raises pydantic.ValidationError if invalid."""
    return Snapshot.model_validate_json(text)


def json_schema() -> dict[str, Any]:
    """The JSON Schema (draft 2020-12) that every snapshot this version writes obeys."""
    schema = Snapshot.model_json_schema(mode="serialization")
    return {"$schema": "https://json-schema.org/draft/2020-12/schema", **schema}


if __name__ == "__main__":
    print(json.dumps(json_schema(), indent=2))
