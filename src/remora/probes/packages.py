"""Packages: what the distribution's package manager has installed.

For now that means dpkg (Debian, Ubuntu and their relatives). `dpkg-query -W` reads
dpkg's database, which every user can read, so this needs no root.

A package dpkg knows about is not always one that is installed. Each goes one of three
ways, by its dpkg status:

- `config-files`: removed, but its config files were left behind. Its name goes in
  `removed`, so a rule looking for a package never matches one that is gone.
- `not-installed`: dpkg only remembers the name. Left out.
- anything else: its files are on disk, even if the install did not finish. It goes in
  `packages`, with that status.

The source package is kept because Debian and Ubuntu security advisories name it:
`libssl3t64` is fixed by an update to `openssl`.

Only the package manager is asked. Snaps, flatpaks, pip packages, containers and programs
copied in by hand are not seen.
"""

from __future__ import annotations

import shlex
from datetime import datetime

from remora.probes.base import NotChecked, Probe, ProbeContext
from remora.probes.command import require_output
from remora.snapshot import (
    Confidence,
    Package,
    PackageListFact,
    PackagesFacts,
    Source,
    StrFact,
    StrListFact,
    now,
)

_FIELDS = (
    "Package",
    "Version",
    "Architecture",
    "source:Package",
    "source:Version",
    "db:Status-Want",
    "db:Status-Status",
)
# dpkg-query itself turns the \t and \n into a tab and a newline.
DPKG_QUERY: tuple[str, ...] = (
    "dpkg-query",
    "-W",
    "-f=" + r"\t".join(f"${{{field}}}" for field in _FIELDS) + r"\n",
)


def parse_dpkg_query(text: str) -> tuple[list[Package], list[str]]:
    """Parse DPKG_QUERY's output into packages on disk, and names of removed ones.

    Raises NotChecked on a line with the wrong shape, rather than losing a package.
    """
    packages: list[Package] = []
    removed: list[str] = []
    for number, line in enumerate(text.split("\n"), start=1):
        if not line:
            continue
        fields = line.split("\t")
        if len(fields) != len(_FIELDS) or not fields[0]:
            raise NotChecked(f"line {number} of dpkg-query's output is not a package")
        name, version, architecture, source, source_version, want, status = fields
        if status == "not-installed":
            continue
        if status == "config-files":
            removed.append(name)
            continue
        packages.append(
            Package(
                name=name,
                version=version,
                architecture=architecture,
                source=source,
                source_version=source_version,
                status=status,
                held=want == "hold",
            )
        )
    return packages, removed


def packages_facts(
    packages: list[Package], removed: list[str], collected_at: datetime
) -> PackagesFacts:
    """Build the `packages` section, with provenance on every fact."""
    source = Source(kind="command", location=shlex.join(DPKG_QUERY))
    observed = Confidence.OBSERVED
    return PackagesFacts(
        manager=StrFact(
            value="dpkg", source=source, confidence=observed, collected_at=collected_at
        ),
        packages=PackageListFact(
            value=tuple(packages), source=source, confidence=observed, collected_at=collected_at
        ),
        removed=StrListFact(
            value=tuple(removed), source=source, confidence=observed, collected_at=collected_at
        ),
    )


class PackagesProbe(Probe):
    """The registered packages probe: fills the snapshot's `packages` section."""

    name = "packages"
    section = PackagesFacts

    def collect(self, ctx: ProbeContext) -> PackagesFacts:
        packages, removed = parse_dpkg_query(require_output(ctx.transport, DPKG_QUERY))
        if not packages:
            # dpkg can be installed as a tool on a system that rpm or apk manages.
            raise NotChecked("dpkg has no packages installed; another manager may be in use")
        return packages_facts(packages, removed, now())
