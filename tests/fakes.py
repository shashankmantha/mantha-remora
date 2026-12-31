"""Test doubles shared by several test files."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from pathlib import Path

from remora.transport import CommandResult, Transport, TransportError
from remora.transport.base import (
    DEFAULT_MAX_FILE_BYTES,
    DEFAULT_MAX_OUTPUT_BYTES,
    DEFAULT_TIMEOUT_S,
    check_command,
)

FIXTURES = Path(__file__).parent / "fixtures"

Commands = Mapping[tuple[str, ...], CommandResult | TransportError]


class FakeTransport(Transport):
    """A machine made of in-memory files and canned command results.

    `files` maps a target path to its bytes, or to an exception to raise when read.
    `commands` maps an exact argument list to its result, or to an exception to raise.
    Commands still go through the real read-only check first, so a test cannot fake
    a command remora would refuse to run. Any other allowed command exits 127.
    """

    def __init__(
        self,
        files: Mapping[str, bytes | TransportError],
        *,
        commands: Commands | None = None,
        target: str = "fake",
    ) -> None:
        self._files = dict(files)
        self._commands = dict(commands or {})
        self._target = target
        self.closed = False
        self.ran: list[tuple[str, ...]] = []

    @property
    def target(self) -> str:
        return self._target

    def run(
        self,
        argv: Sequence[str],
        *,
        timeout: float = DEFAULT_TIMEOUT_S,
        max_output: int = DEFAULT_MAX_OUTPUT_BYTES,
    ) -> CommandResult:
        command = check_command(argv)
        self.ran.append(command)
        value = self._commands.get(command)
        if isinstance(value, TransportError):
            raise value
        if value is None:
            return CommandResult(command, 127, "", f"{command[0]}: not faked", 0.0)
        return value

    def read_file(self, path: str, *, max_bytes: int = DEFAULT_MAX_FILE_BYTES) -> bytes | None:
        value = self._files.get(path)
        if isinstance(value, TransportError):
            raise value
        return value

    def close(self) -> None:
        self.closed = True


def os_release(name: str) -> bytes:
    """Bytes of a saved os-release file from tests/fixtures/os-release/."""
    return (FIXTURES / "os-release" / name).read_bytes()


def result(
    argv: Sequence[str], stdout: str = "", *, exit_code: int = 0, stderr: str = ""
) -> CommandResult:
    """A canned command result."""
    return CommandResult(tuple(argv), exit_code, stdout, stderr, 0.0)


def saved_output(command: str, name: str) -> str:
    """A command's saved output, from tests/fixtures/COMMAND/NAME."""
    return (FIXTURES / command / name).read_text()


def ls_command(directory: str) -> tuple[str, ...]:
    """The exact command `remora.probes.listing` lists a directory with."""
    return ("ls", "-1A", "--", directory)


def machine(
    name: str,
) -> tuple[
    dict[str, bytes | TransportError], dict[tuple[str, ...], CommandResult | TransportError]
]:
    """Files and `ls` results for a saved file tree in tests/fixtures/machines/NAME/.

    The tree mirrors the target's root: `NAME/etc/ssh/sshd_config` is the target's
    `/etc/ssh/sshd_config`. Every directory in it can be listed with `ls`. Callers
    add or replace entries to make a file unreadable or a command fail.
    """
    root = FIXTURES / "machines" / name
    files: dict[str, bytes | TransportError] = {}
    commands: dict[tuple[str, ...], CommandResult | TransportError] = {}
    for path in sorted(root.rglob("*")):
        target = "/" + path.relative_to(root).as_posix()
        if path.is_dir():
            names = "".join(f"{child.name}\n" for child in sorted(path.iterdir()))
            commands[ls_command(target)] = result(ls_command(target), names)
        else:
            files[target] = path.read_bytes()
    return files, commands


def proc_sys(
    name: str,
) -> tuple[
    dict[str, bytes | TransportError], dict[tuple[str, ...], CommandResult | TransportError]
]:
    """/proc/sys files, and `ls` results for their directories, from a saved `sysctl -a`.

    The dump is tests/fixtures/sysctl/NAME, one `key = value` per line. Its keys must
    have no dot inside a part, which holds for everything but VLAN interface names.
    """
    files: dict[str, bytes | TransportError] = {}
    entries: dict[str, set[str]] = {}
    for line in (FIXTURES / "sysctl" / name).read_text().splitlines():
        key, _, value = line.partition(" = ")
        path = "/proc/sys/" + key.replace(".", "/")
        files[path] = f"{value}\n".encode()
        while path != "/proc/sys":
            path, _, entry = path.rpartition("/")
            entries.setdefault(path, set()).add(entry)
    commands: dict[tuple[str, ...], CommandResult | TransportError] = {
        ls_command(directory): result(
            ls_command(directory), "".join(f"{entry}\n" for entry in sorted(found))
        )
        for directory, found in entries.items()
    }
    return files, commands
