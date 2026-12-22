"""List a directory on the target, telling "not there" apart from "not allowed".

Transports return None for a file that is missing and for one that cannot be read. A
probe that needs to know which can list the directory: a name is visible there even
when its contents are not.
"""

from __future__ import annotations

from remora.transport import TargetLost, Transport, TransportError


def list_dir(transport: Transport, directory: str) -> list[str] | None:
    """Names in a directory; [] if it does not exist; None if it cannot be listed."""
    try:
        result = transport.run(("ls", "-1A", "--", directory))
    except TargetLost:
        raise
    except TransportError:
        return None
    if result.ok:
        return [line for line in result.stdout.splitlines() if line]
    if "No such file or directory" in result.stderr:
        return []
    return None
