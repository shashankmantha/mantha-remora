import json
import os
from pathlib import Path

import pytest
from typer.testing import CliRunner

from fakes import FIXTURES, FakeTransport, machine, os_release, proc_sys, result, saved_output
from remora import __version__, cli
from remora.cli import app
from remora.probes.packages import DPKG_QUERY
from remora.probes.services import LIST_UNIT_FILES
from remora.snapshot import loads
from remora.transport import TargetLost, TransportError

runner = CliRunner()


def test_version_flag_prints_version() -> None:
    result = runner.invoke(app, ["--version"])
    assert result.exit_code == 0
    assert result.stdout.strip() == f"remora {__version__}"


def test_short_version_flag() -> None:
    result = runner.invoke(app, ["-V"])
    assert result.exit_code == 0
    assert __version__ in result.stdout


def test_no_arguments_shows_help() -> None:
    result = runner.invoke(app, [])
    assert "Usage" in result.output


def test_scan_without_subcommand_shows_help() -> None:
    result = runner.invoke(app, ["scan"])
    assert "local" in result.output
    assert "ssh" in result.output


def test_scan_local_names_the_distro(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeTransport({"/etc/os-release": os_release("ubuntu-26.04")}, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    result = runner.invoke(app, ["scan", "local"])
    assert result.exit_code == 0
    assert "Ubuntu 26.04 LTS" in result.stdout
    assert "debian" in result.stdout
    assert fake.closed


def test_scan_local_on_this_machine() -> None:
    # The real thing, against whatever Linux runs the tests.
    result = runner.invoke(app, ["scan", "local"])
    assert result.exit_code == 0
    assert "Family" in result.stdout


def test_scan_local_without_os_release_is_not_checked(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(cli, "LocalTransport", lambda: FakeTransport({}, target="local"))
    result = runner.invoke(app, ["scan", "local"])
    assert result.exit_code == 0
    assert "not checked" in result.stdout


def test_scan_ssh_splits_user_and_host(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_ssh(host: str, **kwargs: object) -> FakeTransport:
        seen.update(kwargs, host=host)
        return FakeTransport(
            {"/etc/os-release": os_release("rocky-10")}, target=f"ssh://admin@{host}"
        )

    monkeypatch.setattr(cli, "SSHTransport", fake_ssh)
    result = runner.invoke(app, ["scan", "ssh", "admin@vm1", "-p", "2222"])
    assert result.exit_code == 0
    assert seen["host"] == "vm1"
    assert seen["user"] == "admin"
    assert seen["port"] == 2222
    assert seen["trust_unknown_host"] is False
    assert "Rocky Linux 10.0" in result.stdout
    assert "rhel" in result.stdout


def test_scan_ssh_without_user_passes_none(monkeypatch: pytest.MonkeyPatch) -> None:
    seen: dict[str, object] = {}

    def fake_ssh(host: str, **kwargs: object) -> FakeTransport:
        seen.update(kwargs, host=host)
        return FakeTransport({"/etc/os-release": os_release("debian-13")})

    monkeypatch.setattr(cli, "SSHTransport", fake_ssh)
    result = runner.invoke(app, ["scan", "ssh", "vm1"])
    assert result.exit_code == 0
    assert seen["user"] is None


def test_scan_ssh_connection_failure_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    def refuse(host: str, **kwargs: object) -> FakeTransport:
        raise TransportError(f"cannot connect to {host}")

    monkeypatch.setattr(cli, "SSHTransport", refuse)
    result = runner.invoke(app, ["scan", "ssh", "admin@vm1"])
    assert result.exit_code == 2
    assert "cannot connect" in result.stderr


def test_connection_lost_mid_scan_exits_2(monkeypatch: pytest.MonkeyPatch) -> None:
    fake = FakeTransport({"/etc/os-release": TargetLost("connection lost")})
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    result = runner.invoke(app, ["scan", "local"])
    assert result.exit_code == 2
    assert "connection lost" in result.stderr
    assert fake.closed


def test_scan_local_out_writes_a_valid_snapshot(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = FakeTransport({"/etc/os-release": os_release("ubuntu-26.04")}, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = tmp_path / "vm1.json"
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 0
    assert "Ubuntu 26.04 LTS" in result.stdout  # still prints the table
    assert "Snapshot saved" in result.stderr  # stdout stays the report
    snapshot = loads(out.read_bytes())
    assert snapshot.target == "local"
    assert snapshot.os is not None
    assert snapshot.os.family.value == "debian"
    assert snapshot.started_at <= snapshot.os.id.collected_at <= snapshot.finished_at
    assert [p.name for p in tmp_path.iterdir()] == ["vm1.json"]  # no temp file left


def test_scan_ssh_out_short_flag(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    def fake_ssh(host: str, **kwargs: object) -> FakeTransport:
        return FakeTransport(
            {"/etc/os-release": os_release("rocky-10")}, target=f"ssh://admin@{host}:22"
        )

    monkeypatch.setattr(cli, "SSHTransport", fake_ssh)
    out = tmp_path / "vm1.json"
    result = runner.invoke(app, ["scan", "ssh", "admin@vm1", "-o", str(out)])
    assert result.exit_code == 0
    assert loads(out.read_text()).target == "ssh://admin@vm1:22"


def test_out_records_not_checked(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setattr(cli, "LocalTransport", lambda: FakeTransport({}, target="local"))
    out = tmp_path / "empty.json"
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 0
    data = json.loads(out.read_text())
    assert data["os"] is None
    assert data["probes"]["os"]["status"] == "not_checked"


def test_out_overwrites(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = FakeTransport({"/etc/os-release": os_release("debian-13")}, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = tmp_path / "vm1.json"
    out.write_text("old")
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 0
    assert loads(out.read_text()).os is not None


def test_out_to_missing_directory_fails_before_scanning(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    def must_not_connect(host: str, **kwargs: object) -> FakeTransport:
        raise AssertionError("connected before checking --out")

    monkeypatch.setattr(cli, "SSHTransport", must_not_connect)
    out = tmp_path / "missing" / "vm1.json"
    result = runner.invoke(app, ["scan", "ssh", "vm1", "--out", str(out)])
    assert result.exit_code == 3
    assert "not a directory" in result.stderr


def test_out_write_failure_exits_3(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    fake = FakeTransport({"/etc/os-release": os_release("debian-13")}, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)

    def refuse(*args: object, **kwargs: object) -> None:
        raise PermissionError("read-only file system")

    monkeypatch.setattr(os, "replace", refuse)
    out = tmp_path / "vm1.json"
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 3
    assert "cannot write" in result.stderr
    assert list(tmp_path.iterdir()) == []  # the temp file was cleaned up


def test_no_snapshot_when_the_target_is_lost(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    fake = FakeTransport({"/etc/os-release": TargetLost("connection lost")})
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = tmp_path / "vm1.json"
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 2
    assert not out.exists()


def test_scan_local_out_on_this_machine(tmp_path: Path) -> None:
    out = tmp_path / "self.json"
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 0
    assert loads(out.read_text()).target == "local"


def test_unreadable_os_release_is_not_checked_not_fatal(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    error = TransportError("/etc/os-release is larger than 1048576 bytes")
    monkeypatch.setattr(cli, "LocalTransport", lambda: FakeTransport({"/etc/os-release": error}))
    out = tmp_path / "vm1.json"
    result = runner.invoke(app, ["scan", "local", "--out", str(out)])
    assert result.exit_code == 0
    assert "os: not checked" in result.stdout
    assert "larger than" in result.stdout
    outcome = loads(out.read_text()).probes["os"]
    assert outcome.reason == "/etc/os-release is larger than 1048576 bytes"


def test_text_from_the_target_is_not_rich_markup(monkeypatch: pytest.MonkeyPatch) -> None:
    hostile = b'ID=ubuntu\nPRETTY_NAME="[bold red]Totally Ubuntu[/bold red]"\n'
    fake = FakeTransport({"/etc/os-release": hostile}, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    result = runner.invoke(app, ["scan", "local"])
    assert result.exit_code == 0
    assert "[bold red]Totally Ubuntu[/bold red]" in result.stdout


def test_scan_shows_ssh_settings_and_gaps(monkeypatch: pytest.MonkeyPatch) -> None:
    files, commands = machine("ubuntu-26.04")
    files["/etc/os-release"] = os_release("ubuntu-26.04")
    del files["/etc/ssh/sshd_config.d/50-cloud-init.conf"]  # root-only, as cloud-init makes it
    commands[("sshd", "-T")] = result(
        ("sshd", "-T"), exit_code=1, stderr="sshd: no hostkeys available -- exiting.\n"
    )
    fake = FakeTransport(files, commands=commands, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = runner.invoke(app, ["scan", "local"])
    assert out.exit_code == 0
    text = " ".join(out.stdout.split())  # Rich wraps long lines
    assert "settings from config files (sshd -T: exit code 1: sshd: no hostkeys" in text
    assert "kbdinteractiveauthentication no" in text
    assert "passwordauthentication yes (default)" in text
    assert "Not readable, may change these: /etc/ssh/sshd_config.d/50-cloud-init.conf" in text


def test_scan_shows_effective_ssh_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    files, commands = machine("ubuntu-26.04")
    sshd_t = (FIXTURES / "sshd-T" / "ubuntu-26.04").read_text()
    commands[("sshd", "-T")] = result(("sshd", "-T"), sshd_t)
    fake = FakeTransport(files, commands=commands, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = runner.invoke(app, ["scan", "local"])
    assert out.exit_code == 0
    assert "settings from sshd -T" in out.stdout
    assert "(default)" not in out.stdout
    assert "Not readable" not in out.stdout


def test_scan_shows_account_problems_and_no_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    files, commands = machine("seeded-accounts")
    fake = FakeTransport(files, commands=commands, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = runner.invoke(app, ["scan", "local"])
    assert out.exit_code == 0
    text = " ".join(out.stdout.split())
    assert "Accounts 9 in /etc/passwd" in text
    assert "UID 0 root, toor" in text
    assert "Empty password guest, inline" in text
    assert "descrypt (1), md5crypt (1), sha512crypt (2), yescrypt (1)" in text
    assert "NotARealHash" not in out.output


def test_scan_without_shadow_says_unknown_not_none(monkeypatch: pytest.MonkeyPatch) -> None:
    files, commands = machine("ubuntu-26.04")
    del files["/etc/shadow"]
    fake = FakeTransport(files, commands=commands, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = runner.invoke(app, ["scan", "local"])
    assert out.exit_code == 0
    text = " ".join(out.stdout.split())
    assert "Empty password unknown" in text
    assert "Hash schemes unknown" in text
    assert "Not readable: /etc/shadow (10 password(s) not checked)" in text


def test_scan_shows_kernel_settings_and_gaps(monkeypatch: pytest.MonkeyPatch) -> None:
    files, commands = proc_sys("ubuntu-26.04")
    del files["/proc/sys/net/core/bpf_jit_harden"]  # root-only
    fake = FakeTransport(files, commands=commands, target="local")
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = runner.invoke(app, ["scan", "local"])
    assert out.exit_code == 0
    text = " ".join(out.stdout.split())
    assert "Kernel 7.0.0-14-generic, 47 sysctls read" in text
    assert "kernel.kptr_restrict 1" in text
    assert "Not readable: net.core.bpf_jit_harden" in text


def test_scan_shows_packages_and_services(monkeypatch: pytest.MonkeyPatch) -> None:
    dpkg = saved_output("dpkg-query", "ubuntu-24.04")
    dpkg += "nginx\t1.0\tamd64\tnginx\t1.0\thold\thalf-configured\n"
    dpkg += "telnetd\t1.0\tamd64\tnetkit\t1.0\tdeinstall\tconfig-files\n"
    units = saved_output("systemctl", "ubuntu-24.04")
    fake = FakeTransport(
        {},
        commands={
            DPKG_QUERY: result(DPKG_QUERY, dpkg),
            LIST_UNIT_FILES: result(LIST_UNIT_FILES, units),
        },
        target="local",
    )
    monkeypatch.setattr(cli, "LocalTransport", lambda: fake)
    out = runner.invoke(app, ["scan", "local"])
    assert out.exit_code == 0
    text = " ".join(out.stdout.split())
    assert "Packages 11 from dpkg" in text
    assert "Held back nginx" in text
    assert "Install not finished nginx (half-configured)" in text
    assert "Removed, config left 1" in text
    assert "Services 8 of 37 unit files enabled" in text
    assert "Sockets ssh" in text
