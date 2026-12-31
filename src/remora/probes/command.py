"""Run a command a probe cannot do without, or say why the area was not checked."""

from __future__ import annotations

from collections.abc import Sequence

from remora.probes.base import NotChecked
from remora.transport import Transport

# What a shell, and LocalTransport, return for a program that is not installed.
EXIT_NOT_FOUND = 127


def require_output(transport: Transport, argv: Sequence[str]) -> str:
    """The command's stdout. Raises NotChecked if it is not installed or it failed.

    Output from a failed command is dropped, not used: a list cut short would read as a
    complete one.
    """
    result = transport.run(argv)
    if result.exit_code == EXIT_NOT_FOUND:
        raise NotChecked(f"{argv[0]} is not installed")
    if not result.ok:
        message = next((line.strip() for line in result.stderr.splitlines() if line.strip()), "")
        reason = f"{argv[0]} failed with exit code {result.exit_code}"
        raise NotChecked(f"{reason}: {message}" if message else reason)
    return result.stdout
