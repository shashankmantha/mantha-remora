"""The kernel probe: the running version, and each sysctl read, absent or unread.

`tests/fixtures/sysctl/ubuntu-26.04` is hand-written. Replace it with the output of
`sudo sysctl -a` from the lab VM.
"""

from __future__ import annotations

import json
from typing import Any

import jsonschema
import pytest

from fakes import FakeTransport, ls_command, proc_sys, result
from remora.probes.base import NotChecked, ProbeContext
from remora.probes.kernel import OSRELEASE, SYSCTLS, VERSION, KernelProbe, sysctl_path
from remora.scan import run_scan
from remora.snapshot import Confidence, KernelFacts, ProbeStatus, dumps, json_schema, loads
from remora.transport import CommandResult, TargetLost, TransportError

JIT = "net.core.bpf_jit_harden"
DEBIAN_ONLY = "kernel.unprivileged_userns_clone"


def fake(
    files: dict[str, bytes | TransportError | None] | None = None,
    commands: dict[tuple[str, ...], CommandResult | TransportError] | None = None,
) -> FakeTransport:
    """The Ubuntu fixture. `files` replaces files; None makes one unreadable but still listed."""
    tree, listings = proc_sys("ubuntu-26.04")
    for path, data in (files or {}).items():
        tree.pop(path, None)
        if data is not None:
            tree[path] = data
    return FakeTransport(tree, commands={**listings, **(commands or {})})


def collect(transport: FakeTransport) -> KernelFacts:
    return KernelProbe().collect(ProbeContext(transport=transport, sections={}))


def test_reads_version_and_sysctls() -> None:
    facts = collect(fake())
    assert facts.release.value == "7.0.0-14-generic"
    assert facts.version.value == "#14-Ubuntu SMP PREEMPT_DYNAMIC"
    assert facts.sysctls["kernel.randomize_va_space"].value == "2"
    assert facts.sysctls["net.ipv4.conf.default.accept_source_route"].value == "1"
    assert facts.sysctls["kernel.core_pattern"].value.startswith("|/usr/share/apport/apport -p%p")
    assert facts.unread.value == ()


def test_provenance_names_the_file() -> None:
    fact = collect(fake()).sysctls["kernel.kptr_restrict"]
    assert fact.source.kind == "file"
    assert fact.source.location == "/proc/sys/kernel/kptr_restrict"
    assert fact.confidence is Confidence.OBSERVED


def test_a_sysctl_the_kernel_lacks_is_absent() -> None:
    assert collect(fake()).absent.value == (DEBIAN_ONLY,)


@pytest.mark.parametrize("data", [None, TransportError("head timed out after 30s")])
def test_a_sysctl_only_root_can_read_is_unread(data: TransportError | None) -> None:
    facts = collect(fake({sysctl_path(JIT): data}))
    assert facts.unread.value == (JIT,)
    assert JIT not in facts.sysctls
    assert JIT not in facts.absent.value


def test_when_the_directory_cannot_be_listed_it_is_unread_not_absent() -> None:
    facts = collect(fake(commands={ls_command("/proc/sys/kernel"): TransportError("timed out")}))
    assert facts.unread.value == (DEBIAN_ONLY,)
    assert facts.absent.value == ()


def test_ipv6_turned_off_is_absent() -> None:
    ipv6 = [name for name in SYSCTLS if name.startswith("net.ipv6.")]
    gone: dict[tuple[str, ...], CommandResult | TransportError] = {
        ls_command(directory): result(
            ls_command(directory),
            exit_code=2,
            stderr=f"ls: cannot access '{directory}': No such file or directory\n",
        )
        for directory in {sysctl_path(name).rpartition("/")[0] for name in ipv6}
    }
    facts = collect(fake({sysctl_path(name): None for name in ipv6}, gone))
    assert set(facts.absent.value) == {*ipv6, DEBIAN_ONLY}
    assert facts.unread.value == ()


@pytest.mark.parametrize("hidden", [(), (JIT, "vm.mmap_rnd_bits")])
def test_every_sysctl_lands_in_exactly_one_place(hidden: tuple[str, ...]) -> None:
    facts = collect(fake({sysctl_path(name): None for name in hidden}))
    placed = [*facts.sysctls, *facts.absent.value, *facts.unread.value]
    assert sorted(placed) == sorted(SYSCTLS)
    assert len(set(SYSCTLS)) == len(SYSCTLS)


def test_each_directory_is_listed_at_most_once() -> None:
    transport = fake({sysctl_path(n): None for n in SYSCTLS})
    collect(transport)
    assert len(transport.ran) == len(set(transport.ran))
    assert all(command[0] == "ls" for command in transport.ran)


def test_version_can_be_missing() -> None:
    assert collect(fake({VERSION: None})).version.value is None


def test_without_a_release_it_is_not_checked() -> None:
    with pytest.raises(NotChecked, match="no readable /proc/sys/kernel/osrelease"):
        collect(fake({OSRELEASE: None}))


@pytest.mark.parametrize("path", [OSRELEASE, sysctl_path(JIT)])
def test_lost_connection_propagates(path: str) -> None:
    with pytest.raises(TargetLost):
        collect(fake({path: TargetLost("connection lost")}))


@pytest.mark.parametrize("hidden", [(), (JIT,)])
def test_snapshot_validates_and_round_trips(hidden: tuple[str, ...]) -> None:
    snapshot = run_scan(fake({sysctl_path(name): None for name in hidden}))
    assert snapshot.probes["kernel"].status is ProbeStatus.OK
    text = dumps(snapshot)
    data: dict[str, Any] = json.loads(text)
    jsonschema.Draft202012Validator(json_schema()).validate(data)
    assert loads(text) == snapshot
