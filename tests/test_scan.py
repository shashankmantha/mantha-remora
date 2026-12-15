"""The runner: a failing probe yields "not checked", never a crash."""

from __future__ import annotations

from collections.abc import Callable

import pytest
from pydantic import BaseModel

from fakes import FakeTransport, os_release
from remora.probes.base import NotChecked, Probe, ProbeContext, Registry
from remora.scan import run_probes, run_scan
from remora.snapshot import ProbeStatus, dumps, loads
from remora.transport import CommandNotAllowed, TargetLost, TransportError


class Thing(BaseModel):
    value: int


class Other(BaseModel):
    label: str


def probe(
    name: str,
    collect: Callable[[ProbeContext], BaseModel],
    *,
    requires: tuple[str, ...] = (),
) -> Probe:
    """A test probe named `name` that fills a `Thing` section by calling `collect`."""

    class TestProbe(Probe):
        section = Thing

        def collect(self, ctx: ProbeContext) -> BaseModel:
            return collect(ctx)

    TestProbe.name = name
    TestProbe.requires = requires
    return TestProbe()


def ok(ctx: ProbeContext) -> Thing:
    return Thing(value=1)


def raising(exc: BaseException) -> Callable[[ProbeContext], BaseModel]:
    def collect(ctx: ProbeContext) -> BaseModel:
        raise exc

    return collect


def run(*probes: Probe) -> dict[str, tuple[ProbeStatus, str | None]]:
    result = run_probes(FakeTransport({}), Registry(probes))
    return {name: (o.status, o.reason) for name, o in result.outcomes.items()}


@pytest.mark.parametrize(
    ("exc", "reason"),
    [
        (NotChecked("no config file"), "no config file"),
        (TransportError("/etc/shadow is larger than 1048576 bytes"), "/etc/shadow is larger"),
        (CommandNotAllowed("'rm' is not on the read-only command list"), "not on the read-only"),
        (KeyError("PermitRootLogin"), "probe failed: KeyError: 'PermitRootLogin'"),
        (RuntimeError("bug"), "probe failed: RuntimeError: bug"),
    ],
)
def test_failing_probe_is_not_checked_and_the_scan_goes_on(exc: BaseException, reason: str) -> None:
    outcomes = run(probe("broken", raising(exc)), probe("after", ok))
    status, recorded = outcomes["broken"]
    assert status is ProbeStatus.NOT_CHECKED
    assert recorded is not None and reason in recorded
    assert outcomes["after"] == (ProbeStatus.OK, None)


def test_not_checked_probe_has_no_section() -> None:
    result = run_probes(
        FakeTransport({}), Registry([probe("a", raising(NotChecked("x"))), probe("b", ok)])
    )
    assert set(result.sections) == {"b"}


def test_wrong_section_type_is_not_checked() -> None:
    outcomes = run(probe("a", lambda ctx: Other(label="x")))
    assert outcomes["a"] == (ProbeStatus.NOT_CHECKED, "probe returned Other, not Thing")


def test_target_lost_stops_the_scan() -> None:
    called: list[str] = []

    def later(ctx: ProbeContext) -> Thing:
        called.append("later")
        return Thing(value=1)

    probes = Registry([probe("a", raising(TargetLost("connection lost"))), probe("b", later)])
    with pytest.raises(TargetLost):
        run_probes(FakeTransport({}), probes)
    assert called == []


def test_keyboard_interrupt_is_not_swallowed() -> None:
    with pytest.raises(KeyboardInterrupt):
        run(probe("a", raising(KeyboardInterrupt())))


def test_dependent_probe_is_skipped_when_its_requirement_was_not_checked() -> None:
    called: list[str] = []

    def dependent(ctx: ProbeContext) -> Thing:
        called.append("dependent")
        return Thing(value=1)

    outcomes = run(
        probe("base", raising(NotChecked("x"))),
        probe("dependent", dependent, requires=("base",)),
    )
    assert outcomes["dependent"] == (ProbeStatus.NOT_CHECKED, "needs base, which was not checked")
    assert called == []


def test_dependent_probe_sees_the_earlier_section() -> None:
    def dependent(ctx: ProbeContext) -> Thing:
        return Thing(value=ctx.section("base", Thing).value + 1)

    result = run_probes(
        FakeTransport({}),
        Registry([probe("base", ok), probe("dependent", dependent, requires=("base",))]),
    )
    dependent_section = result.sections["dependent"]
    assert isinstance(dependent_section, Thing)
    assert dependent_section.value == 2


def test_probes_cannot_change_earlier_sections() -> None:
    def tamper(ctx: ProbeContext) -> Thing:
        ctx.sections["base"] = Thing(value=99)  # type: ignore[index]
        return Thing(value=1)

    result = run_probes(FakeTransport({}), Registry([probe("base", ok), probe("t", tamper)]))
    assert result.outcomes["t"].status is ProbeStatus.NOT_CHECKED
    assert result.sections["base"] == Thing(value=1)


def test_outcomes_keep_registry_order() -> None:
    outcomes = run(probe("c", ok), probe("a", raising(NotChecked("x"))), probe("b", ok))
    assert list(outcomes) == ["c", "a", "b"]


# The real registry, through to a snapshot.


def test_run_scan_builds_a_snapshot() -> None:
    fake = FakeTransport({"/etc/os-release": os_release("ubuntu-26.04")}, target="local")
    snapshot = run_scan(fake)
    assert snapshot.target == "local"
    assert snapshot.probes["os"].status is ProbeStatus.OK
    assert snapshot.os is not None
    assert snapshot.os.family.value == "debian"
    assert snapshot.started_at <= snapshot.os.id.collected_at <= snapshot.finished_at
    assert loads(dumps(snapshot)) == snapshot


def test_run_scan_without_os_release() -> None:
    snapshot = run_scan(FakeTransport({}))
    assert snapshot.os is None
    outcome = snapshot.probes["os"]
    assert outcome.status is ProbeStatus.NOT_CHECKED
    assert outcome.reason == "no readable /etc/os-release or /usr/lib/os-release"


def test_run_scan_survives_an_unreadable_os_release() -> None:
    error = TransportError("/etc/os-release is larger than 1048576 bytes")
    snapshot = run_scan(FakeTransport({"/etc/os-release": error}))
    assert snapshot.os is None
    assert snapshot.probes["os"].reason == "/etc/os-release is larger than 1048576 bytes"
