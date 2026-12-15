"""The probe interface: what a probe is, and how it says "not checked".

A probe reads one area of the target (the OS, the SSH server, the accounts) through
a Transport and returns that area's snapshot section. The runner in `remora.scan`
calls every probe in the registry once, in order, and records what happened.

A probe that cannot check its area raises `NotChecked` with a reason a person can
act on. It never returns a guess and never returns an empty section to mean
"nothing found": in the snapshot, a missing section always comes with a reason.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass
from typing import ClassVar

from pydantic import BaseModel

from remora.transport import Transport


class NotChecked(Exception):
    """Raised by a probe that looked and could not tell. The reason goes in the snapshot."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


@dataclass(frozen=True, slots=True)
class ProbeContext:
    """What a probe gets: the transport, and the sections earlier probes produced."""

    transport: Transport
    sections: Mapping[str, BaseModel]

    def section[S: BaseModel](self, name: str, kind: type[S]) -> S:
        """An earlier probe's section, typed.

        Only ask for names in the probe's `requires`: the runner runs a probe only
        when all of those were checked, so they are always present.
        """
        value = self.sections[name]
        if not isinstance(value, kind):
            raise TypeError(f"section {name!r} is {type(value).__name__}, not {kind.__name__}")
        return value


class Probe(ABC):
    """One area of the target, read into one snapshot section.

    Subclasses set three class attributes and implement `collect`:

    - `name`: the snapshot section it fills, such as `os`. Also its key in `probes`.
    - `section`: the model `collect` returns, such as `OSFacts`.
    - `requires`: names of probes that must have checked first, such as `("os",)`
      for a probe that needs the OS family. If one of them was not checked, this
      probe is not run and is recorded as not checked too.
    """

    name: ClassVar[str]
    section: ClassVar[type[BaseModel]]
    requires: ClassVar[tuple[str, ...]] = ()

    @abstractmethod
    def collect(self, ctx: ProbeContext) -> BaseModel:
        """Read the target and return this probe's section, or raise NotChecked.

        Stamp facts with `remora.snapshot.now()` as they are read. A TransportError
        may propagate: the runner turns it into "not checked" with its message.
        """


class Registry:
    """An ordered set of probes, checked when built so a scan can't trip on it later."""

    def __init__(self, probes: Iterable[Probe]) -> None:
        ordered = tuple(probes)
        seen: set[str] = set()
        for probe in ordered:
            if probe.name in seen:
                raise ValueError(f"two probes are named {probe.name!r}")
            missing = [name for name in probe.requires if name not in seen]
            if missing:
                raise ValueError(
                    f"probe {probe.name!r} requires {', '.join(missing)}, "
                    "which must be registered before it"
                )
            seen.add(probe.name)
        self._probes = ordered

    def __iter__(self) -> Iterator[Probe]:
        return iter(self._probes)

    def __len__(self) -> int:
        return len(self._probes)

    @property
    def names(self) -> tuple[str, ...]:
        return tuple(probe.name for probe in self._probes)

    def get(self, name: str) -> Probe:
        for probe in self._probes:
            if probe.name == name:
                return probe
        raise KeyError(name)
