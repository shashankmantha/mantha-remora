"""Command-line entry point for remora.

`remora scan local` checks the machine remora runs on; `remora scan ssh HOST` checks
another machine over SSH. A scan runs every registered probe (`remora.probes.registry`:
for now the OS fingerprint, the SSH server config, the local accounts, the kernel
settings, the packages and the services) and prints what each found. A probe that could
not check its area is shown as "not checked" with the reason, and the scan goes on.
`--out FILE` also saves the scan as a snapshot (see `remora.snapshot`), the JSON that
rules, reports and Atoll read. Later commits add the rules and the report.
Commands such as `explain` and `rules` are added in later commits, each as its own
function here.

Exit codes: 0 the scan ran, even if some probes could not check; 2 the target could
not be reached, or the connection was lost mid-scan (Typer also uses 2 for bad
command-line usage); 3 the snapshot could not be written. Exit code 1
is kept for "findings at or above --fail-on", which a later commit adds.
"""

import os
import tempfile
from collections import Counter
from pathlib import Path
from typing import Annotated

import typer
from rich.console import Console
from rich.markup import escape
from rich.table import Table

from remora import __version__
from remora.scan import run_scan
from remora.snapshot import (
    AccountsFacts,
    Confidence,
    KernelFacts,
    OSFacts,
    PackagesFacts,
    ProbeStatus,
    ServicesFacts,
    Snapshot,
    SSHFacts,
    dumps,
)
from remora.transport import LocalTransport, SSHTransport, TargetLost, Transport, TransportError

EXIT_TARGET_ERROR = 2
EXIT_OUTPUT_ERROR = 3

# The SSH settings the scan prints. The snapshot holds all of them.
SSH_SHOWN: tuple[str, ...] = (
    "port",
    "permitrootlogin",
    "passwordauthentication",
    "kbdinteractiveauthentication",
    "pubkeyauthentication",
    "permitemptypasswords",
    "x11forwarding",
)

# The sysctls the scan prints. The snapshot holds all of them.
SYSCTLS_SHOWN: tuple[str, ...] = (
    "kernel.randomize_va_space",
    "kernel.kptr_restrict",
    "kernel.dmesg_restrict",
    "kernel.unprivileged_bpf_disabled",
    "kernel.yama.ptrace_scope",
    "fs.suid_dumpable",
    "net.ipv4.ip_forward",
    "net.ipv4.tcp_syncookies",
)

app = typer.Typer(
    name="remora",
    help="Read-only security checker for Linux virtual machines.",
    no_args_is_help=True,
    add_completion=False,
)
scan_app = typer.Typer(
    help="Scan a machine. Reads only; never changes the target.",
    no_args_is_help=True,
)
app.add_typer(scan_app, name="scan")

OutOption = Annotated[
    Path | None,
    typer.Option(
        "--out",
        "-o",
        help="Also save the scan as a JSON snapshot to this file (overwrites it).",
        dir_okay=False,
    ),
]

console = Console()
err_console = Console(stderr=True)


def _print_version(value: bool) -> None:
    if value:
        typer.echo(f"remora {__version__}")
        raise typer.Exit()


@app.callback()
def main(
    version: Annotated[
        bool,
        typer.Option(
            "--version",
            "-V",
            help="Show the version and exit.",
            callback=_print_version,
            is_eager=True,
        ),
    ] = False,
) -> None:
    """Find the misconfigurations that make a Linux VM unsafe. Never changes the VM."""


@scan_app.command("local")
def scan_local(out: OutOption = None) -> None:
    """Scan the machine remora is running on."""
    _check_out(out)
    _scan(LocalTransport(), out)


@scan_app.command("ssh")
def scan_ssh(
    host: Annotated[str, typer.Argument(help="Target as HOST or USER@HOST.")],
    port: Annotated[int, typer.Option("--port", "-p", help="SSH port.")] = 22,
    identity: Annotated[
        str | None,
        typer.Option("--identity", "-i", help="Private key file. Default: agent and ~/.ssh keys."),
    ] = None,
    known_hosts: Annotated[
        str | None,
        typer.Option("--known-hosts", help="known_hosts file. Default: ~/.ssh/known_hosts."),
    ] = None,
    trust_unknown_host: Annotated[
        bool,
        typer.Option(
            "--trust-unknown-host",
            help="Connect even if the host key is not in known_hosts. The key is not saved.",
        ),
    ] = False,
    out: OutOption = None,
) -> None:
    """Scan another machine over SSH, without installing anything on it."""
    _check_out(out)
    user, _, hostname = host.rpartition("@")
    try:
        transport = SSHTransport(
            hostname,
            user=user or None,
            port=port,
            key_filename=identity,
            known_hosts=known_hosts,
            trust_unknown_host=trust_unknown_host,
        )
    except TransportError as exc:
        err_console.print(f"[red]error:[/red] {exc}")
        raise typer.Exit(EXIT_TARGET_ERROR) from exc
    _scan(transport, out)


def _check_out(out: Path | None) -> None:
    """Fail before scanning, not after, if the snapshot has nowhere to go."""
    if out is not None and not out.parent.is_dir():
        err_console.print(f"[red]error:[/red] {out.parent} is not a directory")
        raise typer.Exit(EXIT_OUTPUT_ERROR)


def _scan(transport: Transport, out: Path | None = None) -> None:
    """Run the probes against one target, print what they found, optionally save it.

    What is printed is rendered from the snapshot, so the screen and `--out` agree.
    """
    with transport:
        try:
            snapshot = run_scan(transport)
        except TargetLost as exc:
            err_console.print(f"[red]error:[/red] {escape(transport.target)}: {escape(str(exc))}")
            raise typer.Exit(EXIT_TARGET_ERROR) from exc
    _print_snapshot(snapshot)
    if out is not None:
        _write_snapshot(snapshot, out)


def _write_snapshot(snapshot: Snapshot, out: Path) -> None:
    """Write atomically: a crash mid-write never leaves a half-written snapshot behind."""
    try:
        fd, tmp = tempfile.mkstemp(prefix=f".{out.name}.", dir=out.parent)
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                handle.write(dumps(snapshot))
            os.replace(tmp, out)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
    except OSError as exc:
        err_console.print(f"[red]error:[/red] cannot write {out}: {exc}")
        raise typer.Exit(EXIT_OUTPUT_ERROR) from exc
    err_console.print(f"Snapshot saved to {out}")


def _print_snapshot(snapshot: Snapshot) -> None:
    """Print each section that was checked, then each probe that was not, with why.

    Everything read from the target is escaped: a crafted os-release must not be
    able to inject Rich markup (links, styles) into the report.
    """
    console.print(f"[bold]Target[/bold]  {escape(snapshot.target)}")
    if snapshot.os is not None:
        _print_os(snapshot.os)
    if snapshot.ssh is not None:
        _print_ssh(snapshot.ssh)
    if snapshot.accounts is not None:
        _print_accounts(snapshot.accounts)
    if snapshot.kernel is not None:
        _print_kernel(snapshot.kernel)
    if snapshot.packages is not None:
        _print_packages(snapshot.packages)
    if snapshot.services is not None:
        _print_services(snapshot.services)
    for name, outcome in snapshot.probes.items():
        if outcome.status is ProbeStatus.NOT_CHECKED:
            reason = escape(outcome.reason or "no reason given")
            console.print(f"[yellow]{escape(name)}: not checked[/yellow] ({reason})")


def _print_os(facts: OSFacts) -> None:
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    table.add_row("OS", escape(facts.pretty_name.value))
    table.add_row("ID", escape(facts.id.value))
    table.add_row("Version", escape(facts.version_id.value or "-"))
    if facts.version_codename.value:
        table.add_row("Codename", escape(facts.version_codename.value))
    table.add_row("Family", escape(facts.family.value))
    table.add_row("Source", escape(facts.id.source.location))
    console.print(table)


def _print_ssh(facts: SSHFacts) -> None:
    """Print where the SSH settings came from, the main ones, and any gaps."""
    console.print()
    if facts.effective.value:
        console.print("[bold]SSH server[/bold]  settings from sshd -T")
    else:
        why = escape(facts.effective_error.value or "unknown error")
        console.print(f"[bold]SSH server[/bold]  settings from config files (sshd -T: {why})")
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    for keyword in SSH_SHOWN:
        fact = facts.settings.get(keyword)
        if fact is None:
            table.add_row(keyword, "[dim]unknown[/dim]")
            continue
        value = escape(", ".join(fact.value))
        if fact.confidence is Confidence.ASSUMED:
            value += " [dim](default)[/dim]"
        table.add_row(keyword, value)
    console.print(table)
    for path in facts.unread.value:
        console.print(f"[yellow]Not readable, may change these:[/yellow] {escape(path)}")
    if facts.match_blocks.value:
        count = len(facts.match_blocks.value)
        console.print(f"[yellow]{count} Match block(s); their settings are not shown[/yellow]")


def _print_accounts(facts: AccountsFacts) -> None:
    """Print who is root, which passwords are empty, the hash schemes, and any gaps."""
    unknown = len(facts.unknown_passwords.value)
    empty = escape(", ".join(facts.empty_passwords.value))
    if not empty:
        # With passwords unseen, "none" would read as a pass.
        empty = "[dim]unknown[/dim]" if unknown else "none"
    schemes = Counter(fact.value for fact in facts.hash_schemes.values())
    listed = ", ".join(f"{name} ({count})" for name, count in sorted(schemes.items()))
    console.print()
    console.print(f"[bold]Accounts[/bold]  {len(facts.accounts.value)} in /etc/passwd")
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    table.add_row("UID 0", escape(", ".join(facts.uid0.value)) or "none")
    table.add_row("Empty password", empty)
    table.add_row("Hash schemes", listed or ("[dim]unknown[/dim]" if unknown else "none"))
    console.print(table)
    for path in facts.unread.value:
        console.print(
            f"[yellow]Not readable:[/yellow] {escape(path)} ({unknown} password(s) not checked)"
        )
    if facts.unparsed.value:
        where = escape(", ".join(facts.unparsed.value))
        console.print(f"[yellow]Not a local account line:[/yellow] {where}")


def _print_kernel(facts: KernelFacts) -> None:
    """Print the kernel release, the main hardening sysctls, and any gaps."""
    console.print()
    console.print(
        f"[bold]Kernel[/bold]  {escape(facts.release.value)}, {len(facts.sysctls)} sysctls read"
    )
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    for name in SYSCTLS_SHOWN:
        fact = facts.sysctls.get(name)
        if fact is not None:
            table.add_row(name, escape(fact.value))
        elif name in facts.absent.value:
            table.add_row(name, "[dim]not in this kernel[/dim]")
        else:
            table.add_row(name, "[dim]unknown[/dim]")
    console.print(table)
    if facts.unread.value:
        listed = escape(", ".join(facts.unread.value))
        console.print(f"[yellow]Not readable:[/yellow] {listed}")


def _print_packages(facts: PackagesFacts) -> None:
    """Print how many packages there are, and name the ones in an unusual state."""
    packages = facts.packages.value
    held = [package.name for package in packages if package.held]
    unfinished = [
        f"{package.name} ({package.status})"
        for package in packages
        if package.status != "installed"
    ]
    console.print()
    console.print(f"[bold]Packages[/bold]  {len(packages)} from {escape(facts.manager.value)}")
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    table.add_row("Held back", escape(", ".join(held)) or "none")
    table.add_row("Install not finished", escape(", ".join(unfinished)) or "none")
    table.add_row("Removed, config left", str(len(facts.removed.value)))
    console.print(table)


def _print_services(facts: ServicesFacts) -> None:
    """Print the enabled units, grouped by what kind of unit they are."""
    console.print()
    console.print(
        f"[bold]Services[/bold]  {len(facts.enabled.value)} of {len(facts.unit_files)} "
        "unit files enabled"
    )
    table = Table(show_header=False, box=None, pad_edge=False)
    table.add_column(style="bold")
    table.add_column()
    for label, suffix in (("Services", ".service"), ("Sockets", ".socket"), ("Timers", ".timer")):
        names = [n.removesuffix(suffix) for n in facts.enabled.value if n.endswith(suffix)]
        table.add_row(label, escape(", ".join(names)) or "none")
    console.print(table)
