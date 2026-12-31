"""The probes a scan runs, in the order it runs them.

A probe can only `require` probes listed above it. Adding a probe means adding it
here and adding its section to `remora.snapshot.Snapshot` (a schema change);
`tests/test_probe_registry.py` fails if the two disagree.
"""

from remora.probes.accounts import AccountsProbe
from remora.probes.base import Registry
from remora.probes.kernel import KernelProbe
from remora.probes.os import OSProbe
from remora.probes.packages import PackagesProbe
from remora.probes.services import ServicesProbe
from remora.probes.ssh import SSHProbe

DEFAULT_REGISTRY = Registry(
    [
        OSProbe(),
        SSHProbe(),
        AccountsProbe(),
        KernelProbe(),
        PackagesProbe(),
        ServicesProbe(),
    ]
)
