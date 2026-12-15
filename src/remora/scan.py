"""The runner: one scan of one target, from the registered probes to a snapshot.

Every probe in the registry runs once, in order. Whatever goes wrong inside one
probe becomes that probe's "not checked", with the reason, and the scan moves on:

- `NotChecked`: the probe looked and could not tell, such as no os-release file.
- `TransportError`: one read or command failed (too large, timed out, or a program
  not on the read-only list). The error message is the reason.
- Any other exception: a bug in the probe. It is recorded, not raised, so one broken
  probe never costs the rest of the scan; the reason names the exception.
- A probe whose required probe was not checked is not run at all.

Only `TargetLost` stops the scan. Once the connection is gone every later probe
would fail the same way, and a snapshot full of "not checked" would describe the
network, not the target. `KeyboardInterrupt` also passes through.
"""

from __future__ import annotations

from dataclasses import dataclass
from types import MappingProxyType

from pydantic import BaseModel

from remora.probes.base import NotChecked, Probe, ProbeContext, Registry
from remora.probes.registry import DEFAULT_REGISTRY
from remora.snapshot import ProbeOutcome, ProbeStatus, Snapshot, new_snapshot, now
from remora.transport import TargetLost, Transport, TransportError


@dataclass(frozen=True, slots=True)
class ProbeRun:
    """What the probes produced: an outcome for each, a section for each that checked."""

    outcomes: dict[str, ProbeOutcome]
    sections: dict[str, BaseModel]


def run_scan(transport: Transport, registry: Registry = DEFAULT_REGISTRY) -> Snapshot:
    """Scan one target and return its snapshot. Raises TargetLost, and nothing else."""
    started_at = now()
    run = run_probes(transport, registry)
    return new_snapshot(
        transport.target,
        started_at=started_at,
        finished_at=now(),
        probes=run.outcomes,
        sections=run.sections,
    )


def run_probes(transport: Transport, registry: Registry) -> ProbeRun:
    """Run every probe in order. A probe sees only the sections of probes before it."""
    outcomes: dict[str, ProbeOutcome] = {}
    sections: dict[str, BaseModel] = {}
    ctx = ProbeContext(transport=transport, sections=MappingProxyType(sections))
    for probe in registry:
        outcome, section = _run_one(probe, ctx, outcomes)
        outcomes[probe.name] = outcome
        if section is not None:
            sections[probe.name] = section
    return ProbeRun(outcomes=outcomes, sections=sections)


def _run_one(
    probe: Probe, ctx: ProbeContext, outcomes: dict[str, ProbeOutcome]
) -> tuple[ProbeOutcome, BaseModel | None]:
    unmet = [name for name in probe.requires if outcomes[name].status is not ProbeStatus.OK]
    if unmet:
        return _not_checked(f"needs {', '.join(unmet)}, which was not checked"), None
    try:
        section = probe.collect(ctx)
    except NotChecked as exc:
        return _not_checked(exc.reason), None
    except TargetLost:
        raise
    except TransportError as exc:
        return _not_checked(str(exc)), None
    except Exception as exc:
        return _not_checked(f"probe failed: {type(exc).__name__}: {exc}"), None
    if not isinstance(section, probe.section):
        expected = probe.section.__name__
        return _not_checked(f"probe returned {type(section).__name__}, not {expected}"), None
    return ProbeOutcome(status=ProbeStatus.OK), section


def _not_checked(reason: str) -> ProbeOutcome:
    return ProbeOutcome(status=ProbeStatus.NOT_CHECKED, reason=reason)
