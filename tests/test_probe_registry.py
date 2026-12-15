"""The registry: probe order and names, and agreement with the snapshot's sections."""

from __future__ import annotations

import pytest
from pydantic import BaseModel

from remora.probes.base import Probe, ProbeContext, Registry
from remora.probes.registry import DEFAULT_REGISTRY
from remora.snapshot import SECTION_NAMES, Snapshot


class Thing(BaseModel):
    value: int


def make(name: str, requires: tuple[str, ...] = ()) -> Probe:
    class TestProbe(Probe):
        section = Thing

        def collect(self, ctx: ProbeContext) -> Thing:
            return Thing(value=0)

    TestProbe.name = name
    TestProbe.requires = requires
    return TestProbe()


def test_keeps_order() -> None:
    registry = Registry([make("b"), make("a")])
    assert registry.names == ("b", "a")
    assert len(registry) == 2
    assert registry.get("a").name == "a"


def test_unknown_name() -> None:
    with pytest.raises(KeyError):
        Registry([]).get("os")


def test_duplicate_names_are_refused() -> None:
    with pytest.raises(ValueError, match="two probes are named 'os'"):
        Registry([make("os"), make("os")])


def test_requirement_must_come_first() -> None:
    with pytest.raises(ValueError, match="requires os"):
        Registry([make("ssh", requires=("os",)), make("os")])


def test_requirement_must_exist() -> None:
    with pytest.raises(ValueError, match="requires os"):
        Registry([make("ssh", requires=("os",))])


def test_default_registry_fills_every_snapshot_section() -> None:
    # A probe without a section, or a section without a probe, is caught here.
    assert set(DEFAULT_REGISTRY.names) == SECTION_NAMES


@pytest.mark.parametrize("probe", list(DEFAULT_REGISTRY), ids=lambda p: p.name)
def test_section_type_matches_the_snapshot_field(probe: Probe) -> None:
    assert Snapshot.model_fields[probe.name].annotation == probe.section | None


def test_os_comes_first() -> None:
    # Later probes will require it for the OS family.
    assert DEFAULT_REGISTRY.names[0] == "os"
