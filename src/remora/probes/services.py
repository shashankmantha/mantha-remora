"""Services: systemd's unit files, and which of them are enabled.

`systemctl list-unit-files` prints each unit file and its state. It needs no root.

Three kinds of unit are listed, because each can start a service. A socket starts one
when a connection arrives, and a timer starts one on a schedule. Ubuntu's SSH server is
the case that matters most: `ssh.service` is disabled and `ssh.socket` is enabled, so a
list of services alone would say SSH is off.

`enabled` is about what is set to start, not what is running. A unit that is not in it
can still start: a `static` unit when another unit asks for it, a `generated` one from an
old init script, or any unit started by hand. The state of every unit is in `unit_files`.

Only systemd is read. On a system with another init (Alpine, most containers) this is
not checked. Units of per-user systemd instances are not seen.
"""

from __future__ import annotations

import shlex
from datetime import datetime

from remora.probes.base import NotChecked, Probe, ProbeContext
from remora.probes.command import require_output
from remora.snapshot import Confidence, ServicesFacts, Source, StrFact, StrListFact, now

LIST_UNIT_FILES: tuple[str, ...] = (
    "systemctl",
    "list-unit-files",
    "--type=service,socket,timer",
    "--full",
    "--no-legend",
    "--no-pager",
)

# `enabled-runtime` is enabled until the next reboot.
ENABLED_STATES = frozenset({"enabled", "enabled-runtime"})


def parse_unit_files(text: str) -> dict[str, str]:
    """Parse LIST_UNIT_FILES's output into states by unit name.

    A line is `name state`, then the vendor's preset on newer systemd, which is not kept.
    Raises NotChecked on a line with the wrong shape, rather than losing a unit.
    """
    states: dict[str, str] = {}
    for number, line in enumerate(text.splitlines(), start=1):
        fields = line.split()
        if not fields:
            continue
        if len(fields) < 2 or not fields[0].endswith((".service", ".socket", ".timer")):
            raise NotChecked(f"line {number} of systemctl's output is not a unit file")
        states[fields[0]] = fields[1]
    return states


def services_facts(states: dict[str, str], collected_at: datetime) -> ServicesFacts:
    """Build the `services` section, with provenance on every fact."""
    source = Source(kind="command", location=shlex.join(LIST_UNIT_FILES))
    return ServicesFacts(
        unit_files={
            name: StrFact(
                value=state,
                source=source,
                confidence=Confidence.OBSERVED,
                collected_at=collected_at,
            )
            for name, state in sorted(states.items())
        },
        enabled=StrListFact(
            value=tuple(sorted(name for name, state in states.items() if state in ENABLED_STATES)),
            source=source,
            confidence=Confidence.DERIVED,
            collected_at=collected_at,
        ),
    )


class ServicesProbe(Probe):
    """The registered services probe: fills the snapshot's `services` section."""

    name = "services"
    section = ServicesFacts

    def collect(self, ctx: ProbeContext) -> ServicesFacts:
        states = parse_unit_files(require_output(ctx.transport, LIST_UNIT_FILES))
        if not states:
            raise NotChecked("systemctl listed no unit files")
        return services_facts(states, now())
