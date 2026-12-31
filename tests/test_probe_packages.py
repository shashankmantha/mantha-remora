"""The packages probe: what is on disk, what was removed, and when it cannot tell.

`tests/fixtures/dpkg-query/ubuntu-24.04` is real output, cut to ten packages.
"""

from __future__ import annotations

import json
from typing import Any

import jsonschema
import pytest

from fakes import FakeTransport, result, saved_output
from remora.probes.base import NotChecked, ProbeContext
from remora.probes.packages import DPKG_QUERY, PackagesProbe, parse_dpkg_query
from remora.scan import run_scan
from remora.snapshot import Confidence, PackagesFacts, ProbeStatus, dumps, json_schema, loads
from remora.transport import CommandResult, CommandTimeout, TargetLost, TransportError

UBUNTU = saved_output("dpkg-query", "ubuntu-24.04")


def fake(value: str | CommandResult | TransportError) -> FakeTransport:
    """A machine whose dpkg-query prints this text, or ends this way."""
    outcome = result(DPKG_QUERY, value) if isinstance(value, str) else value
    return FakeTransport({}, commands={DPKG_QUERY: outcome})


def collect(value: str | CommandResult | TransportError) -> PackagesFacts:
    return PackagesProbe().collect(ProbeContext(transport=fake(value), sections={}))


def row(name: str, *, want: str = "install", status: str = "installed", arch: str = "amd64") -> str:
    return f"{name}\t1.0\t{arch}\t{name}-src\t1.0\t{want}\t{status}\n"


def test_reads_packages() -> None:
    facts = collect(UBUNTU)
    assert facts.manager.value == "dpkg"
    assert len(facts.packages.value) == 10
    assert facts.removed.value == ()
    ssh = next(p for p in facts.packages.value if p.name == "openssh-server")
    assert ssh.version == "1:9.6p1-3ubuntu13.20"
    assert ssh.architecture == "amd64"
    assert ssh.status == "installed"
    assert not ssh.held


def test_source_package_can_have_another_name() -> None:
    libssl = next(p for p in collect(UBUNTU).packages.value if p.name == "libssl3t64")
    assert libssl.source == "openssl"


def test_provenance_names_the_command() -> None:
    fact = collect(UBUNTU).packages
    assert fact.source.kind == "command"
    assert fact.source.location.startswith("dpkg-query -W '-f=${Package}")
    assert fact.confidence is Confidence.OBSERVED


def test_a_removed_package_is_not_a_package() -> None:
    facts = collect(row("bash") + row("telnetd", want="deinstall", status="config-files"))
    assert [p.name for p in facts.packages.value] == ["bash"]
    assert facts.removed.value == ("telnetd",)


def test_a_package_dpkg_only_remembers_is_left_out() -> None:
    text = row("bash") + "ghost\t\t\tghost\t\tunknown\tnot-installed\n"
    packages, removed = parse_dpkg_query(text)
    assert [p.name for p in packages] == ["bash"]
    assert removed == []


@pytest.mark.parametrize(
    "status", ["unpacked", "half-configured", "half-installed", "triggers-pending"]
)
def test_an_unfinished_install_is_on_disk(status: str) -> None:
    (package,) = collect(row("nginx", status=status)).packages.value
    assert package.status == status


def test_held() -> None:
    packages = collect(row("linux-generic", want="hold") + row("bash")).packages.value
    assert [(p.name, p.held) for p in packages] == [("linux-generic", True), ("bash", False)]


def test_two_architectures_are_both_kept() -> None:
    packages = collect(row("libc6") + row("libc6", arch="i386")).packages.value
    assert [p.architecture for p in packages] == ["amd64", "i386"]


@pytest.mark.parametrize("line", ["bash 1.0 amd64", "\t1\tall\tx\t1\tinstall\tinstalled"])
def test_a_malformed_line_is_not_checked(line: str) -> None:
    with pytest.raises(NotChecked, match="line 2 of dpkg-query's output"):
        collect(row("bash") + line + "\n")


def test_without_dpkg_it_is_not_checked() -> None:
    with pytest.raises(NotChecked, match=r"^dpkg-query is not installed$"):
        collect(result(DPKG_QUERY, exit_code=127, stderr="sh: 1: dpkg-query: not found\n"))


def test_an_empty_dpkg_database_is_not_checked() -> None:
    # Rocky with the dpkg tool installed looks like this.
    with pytest.raises(NotChecked, match="another manager may be in use"):
        collect("")


def test_output_of_a_failed_command_is_not_used() -> None:
    failed = result(DPKG_QUERY, row("bash"), exit_code=2, stderr="\ndpkg-query: error: bad\n")
    with pytest.raises(NotChecked, match="failed with exit code 2: dpkg-query: error: bad"):
        collect(failed)


def test_a_timeout_is_not_checked_and_the_scan_goes_on() -> None:
    snapshot = run_scan(fake(CommandTimeout("dpkg-query timed out after 30s")))
    assert snapshot.packages is None
    assert snapshot.probes["packages"].reason == "dpkg-query timed out after 30s"


def test_lost_connection_propagates() -> None:
    with pytest.raises(TargetLost):
        collect(TargetLost("connection lost"))


def test_snapshot_validates_and_round_trips() -> None:
    snapshot = run_scan(fake(UBUNTU))
    assert snapshot.probes["packages"].status is ProbeStatus.OK
    text = dumps(snapshot)
    data: dict[str, Any] = json.loads(text)
    jsonschema.Draft202012Validator(json_schema()).validate(data)
    assert loads(text) == snapshot
