"""Kernel: the running version, and the sysctls that harden it.

Everything comes from files under `/proc/sys`, where the kernel shows each sysctl as a
file: `kernel.kptr_restrict` is `/proc/sys/kernel/kptr_restrict`. These are the values
in force now. What `/etc/sysctl.d` would set at the next boot is not read, so a value
someone changed by hand since boot is reported as it is, not as configured.

Only the sysctls in `SYSCTLS` are read. Each ends up in exactly one of three places:

- `sysctls`: read, with its value.
- `absent`: this kernel does not have it. Some are specific to a distribution or a
  version, and all of net.ipv6 is gone when IPv6 is off.
- `unread`: it is there, or might be, but remora could not read it. The kernel shows a
  few of these to root only, such as `net.core.bpf_jit_harden`.

In a container the kernel is the host's, and so are most of these values.
"""

from __future__ import annotations

from datetime import datetime

from remora.probes.base import NotChecked, Probe, ProbeContext
from remora.probes.listing import list_dir
from remora.snapshot import (
    Confidence,
    KernelFacts,
    OptionalStrFact,
    Source,
    StrFact,
    StrListFact,
    now,
)
from remora.transport import TargetLost, Transport, TransportError

PROC_SYS = "/proc/sys"
OSRELEASE = f"{PROC_SYS}/kernel/osrelease"
VERSION = f"{PROC_SYS}/kernel/version"

# Read for each of `all` and `default`. An interface can still differ from both.
_IPV4_CONF = (
    "accept_redirects",
    "accept_source_route",
    "log_martians",
    "rp_filter",
    "secure_redirects",
    "send_redirects",
)
_IPV6_CONF = (
    "accept_ra",
    "accept_redirects",
    "accept_source_route",
    "disable_ipv6",
    "forwarding",
)

SYSCTLS: tuple[str, ...] = (
    # Kernel memory layout and attack surface.
    "dev.tty.ldisc_autoload",
    "kernel.apparmor_restrict_unprivileged_userns",  # Ubuntu
    "kernel.core_pattern",
    "kernel.dmesg_restrict",
    "kernel.io_uring_disabled",
    "kernel.kexec_load_disabled",
    "kernel.kptr_restrict",
    "kernel.modules_disabled",
    "kernel.perf_event_paranoid",
    "kernel.randomize_va_space",
    "kernel.sysrq",
    "kernel.unprivileged_bpf_disabled",
    "kernel.unprivileged_userns_clone",  # Debian
    "kernel.yama.ptrace_scope",
    "net.core.bpf_jit_harden",
    "vm.mmap_min_addr",
    "vm.mmap_rnd_bits",
    "vm.unprivileged_userfaultfd",
    # Files: link and temp-directory attacks, core dumps of setuid programs.
    "fs.protected_fifos",
    "fs.protected_hardlinks",
    "fs.protected_regular",
    "fs.protected_symlinks",
    "fs.suid_dumpable",
    # Network.
    "net.ipv4.icmp_echo_ignore_broadcasts",
    "net.ipv4.icmp_ignore_bogus_error_responses",
    "net.ipv4.ip_forward",
    "net.ipv4.tcp_syncookies",
    *(f"net.ipv4.conf.{scope}.{key}" for scope in ("all", "default") for key in _IPV4_CONF),
    *(f"net.ipv6.conf.{scope}.{key}" for scope in ("all", "default") for key in _IPV6_CONF),
)


def sysctl_path(name: str) -> str:
    """The file for a sysctl. Only for names in SYSCTLS: none has a dot inside a part."""
    return f"{PROC_SYS}/{name.replace('.', '/')}"


def read_value(transport: Transport, path: str) -> str | None:
    """A /proc/sys file's value, or None if it is missing or unreadable."""
    try:
        data = transport.read_file(path)
    except TargetLost:
        raise
    except TransportError:
        return None
    return None if data is None else data.decode("utf-8", errors="replace").strip()


def read_sysctls(transport: Transport) -> tuple[dict[str, str], list[str], list[str]]:
    """Read every sysctl in SYSCTLS. Returns (values, absent, unread)."""
    values: dict[str, str] = {}
    absent: list[str] = []
    unread: list[str] = []
    listings: dict[str, list[str] | None] = {}
    for name in sorted(SYSCTLS):
        path = sysctl_path(name)
        value = read_value(transport, path)
        if value is not None:
            values[name] = value
            continue
        directory, _, file = path.rpartition("/")
        if directory not in listings:
            listings[directory] = list_dir(transport, directory)
        listing = listings[directory]
        if listing is not None and file not in listing:
            absent.append(name)
        else:
            unread.append(name)
    return values, absent, unread


def kernel_facts(
    release: str,
    version: str | None,
    sysctls: tuple[dict[str, str], list[str], list[str]],
    collected_at: datetime,
) -> KernelFacts:
    """Build the `kernel` section, with provenance on every fact."""
    values, absent, unread = sysctls
    observed = Confidence.OBSERVED

    def source(path: str) -> Source:
        return Source(kind="file", location=path)

    def names(found: list[str]) -> StrListFact:
        return StrListFact(
            value=tuple(found),
            source=source(PROC_SYS),
            confidence=observed,
            collected_at=collected_at,
        )

    return KernelFacts(
        release=StrFact(
            value=release, source=source(OSRELEASE), confidence=observed, collected_at=collected_at
        ),
        version=OptionalStrFact(
            value=version, source=source(VERSION), confidence=observed, collected_at=collected_at
        ),
        sysctls={
            name: StrFact(
                value=value,
                source=source(sysctl_path(name)),
                confidence=observed,
                collected_at=collected_at,
            )
            for name, value in values.items()
        },
        absent=names(absent),
        unread=names(unread),
    )


class KernelProbe(Probe):
    """The registered kernel probe: fills the snapshot's `kernel` section."""

    name = "kernel"
    section = KernelFacts

    def collect(self, ctx: ProbeContext) -> KernelFacts:
        release = read_value(ctx.transport, OSRELEASE)
        if not release:
            raise NotChecked(f"no readable {OSRELEASE}")
        version = read_value(ctx.transport, VERSION)
        return kernel_facts(release, version, read_sysctls(ctx.transport), now())
