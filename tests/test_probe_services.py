"""The services probe: every unit file's state, which are enabled, and when it cannot tell.

`tests/fixtures/systemctl/ubuntu-24.04` is real output, cut to some forty units.
"""

from __future__ import annotations

import json
from typing import Any

import jsonschema
import pytest

from fakes import FakeTransport, result, saved_output
from remora.probes.base import NotChecked, ProbeContext
from remora.probes.services import LIST_UNIT_FILES, ServicesProbe
from remora.scan import run_scan
from remora.snapshot import Confidence, ProbeStatus, ServicesFacts, dumps, json_schema, loads
from remora.transport import CommandResult, TargetLost, TransportError

UBUNTU = saved_output("systemctl", "ubuntu-24.04")


def fake(value: str | CommandResult | TransportError) -> FakeTransport:
    """A machine whose systemctl prints this text, or ends this way."""
    outcome = result(LIST_UNIT_FILES, value) if isinstance(value, str) else value
    return FakeTransport({}, commands={LIST_UNIT_FILES: outcome})


def collect(value: str | CommandResult | TransportError) -> ServicesFacts:
    return ServicesProbe().collect(ProbeContext(transport=fake(value), sections={}))


def test_reads_every_unit_and_its_state() -> None:
    facts = collect(UBUNTU)
    assert len(facts.unit_files) == len(UBUNTU.splitlines())
    assert facts.unit_files["hwclock.service"].value == "masked"
    assert facts.unit_files["autovt@.service"].value == "alias"
    assert facts.unit_files["dbus.service"].value == "static"


def test_ssh_started_by_its_socket_is_seen() -> None:
    facts = collect(UBUNTU)
    assert facts.unit_files["ssh.service"].value == "disabled"
    assert "ssh.service" not in facts.enabled.value
    assert "ssh.socket" in facts.enabled.value


def test_the_vendor_preset_is_not_mistaken_for_the_state() -> None:
    # `systemd-networkd.service  disabled enabled`: enabled is only what the vendor suggests.
    assert "systemd-networkd.service" not in collect(UBUNTU).enabled.value


def test_older_systemd_prints_no_preset() -> None:
    facts = collect("cron.service enabled\nrsync.service disabled\n")
    assert facts.enabled.value == ("cron.service",)


@pytest.mark.parametrize(
    ("state", "enabled"),
    [
        ("enabled", True),
        ("enabled-runtime", True),
        ("linked", False),
        ("generated", False),
        ("indirect", False),
        ("masked", False),
        ("bad", False),
    ],
)
def test_which_states_count_as_enabled(state: str, enabled: bool) -> None:
    facts = collect(f"x.service {state} -\n")
    assert facts.unit_files["x.service"].value == state
    assert (facts.enabled.value == ("x.service",)) is enabled


def test_provenance_and_confidence() -> None:
    facts = collect(UBUNTU)
    command = "systemctl list-unit-files --type=service,socket,timer --full --no-legend --no-pager"
    assert facts.unit_files["ssh.socket"].source.location == command
    assert facts.unit_files["ssh.socket"].confidence is Confidence.OBSERVED
    assert facts.enabled.confidence is Confidence.DERIVED


@pytest.mark.parametrize("line", ["ssh.service", "2 unit files listed."])
def test_a_malformed_line_is_not_checked(line: str) -> None:
    with pytest.raises(NotChecked, match="line 2 of systemctl's output"):
        collect(f"cron.service enabled enabled\n{line}\n")


def test_without_systemd_it_is_not_checked() -> None:
    with pytest.raises(NotChecked, match=r"^systemctl is not installed$"):
        collect(result(LIST_UNIT_FILES, exit_code=127))


def test_no_unit_files_is_not_checked() -> None:
    with pytest.raises(NotChecked, match="listed no unit files"):
        collect("")


def test_a_failure_gives_systemctls_reason() -> None:
    failed = result(LIST_UNIT_FILES, exit_code=1, stderr="Failed to connect to bus\n")
    with pytest.raises(NotChecked, match="failed with exit code 1: Failed to connect to bus"):
        collect(failed)


def test_a_failure_without_a_message() -> None:
    with pytest.raises(NotChecked, match=r"^systemctl failed with exit code 1$"):
        collect(result(LIST_UNIT_FILES, exit_code=1))


def test_lost_connection_propagates() -> None:
    with pytest.raises(TargetLost):
        collect(TargetLost("connection lost"))


def test_snapshot_validates_and_round_trips() -> None:
    snapshot = run_scan(fake(UBUNTU))
    assert snapshot.probes["services"].status is ProbeStatus.OK
    text = dumps(snapshot)
    data: dict[str, Any] = json.loads(text)
    jsonschema.Draft202012Validator(json_schema()).validate(data)
    assert loads(text) == snapshot
