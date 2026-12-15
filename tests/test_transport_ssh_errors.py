"""SSH transport error handling, without a real server.

`test_transport_ssh.py` needs a live host; these tests swap paramiko's client for a
fake so CI can check how a dropped or refused connection is reported.
"""

from __future__ import annotations

import paramiko
import pytest

from remora.transport import SSHTransport, TargetLost, TransportError


class FakeChannel:
    """A channel whose command finishes at once with the given exit status."""

    def __init__(self, exit_status: int, on_close: FakeSSH | None = None) -> None:
        self._exit_status = exit_status
        self._on_close = on_close
        self.eof_received = True

    def exec_command(self, command: str) -> None:
        if self._on_close is not None:
            self._on_close.active = False  # the connection drops while the command runs

    def recv_ready(self) -> bool:
        return False

    def recv_stderr_ready(self) -> bool:
        return False

    def exit_status_ready(self) -> bool:
        return True

    def recv_exit_status(self) -> int:
        return self._exit_status

    def close(self) -> None:
        pass


class FakeSSH:
    """Stands in for paramiko.Transport: the live connection under the client."""

    def __init__(self, *, active: bool = True) -> None:
        self.active = active
        self.channel: FakeChannel | paramiko.SSHException = FakeChannel(0)
        self.drop_on_open = False

    def is_active(self) -> bool:
        return self.active

    def open_session(self) -> FakeChannel:
        if isinstance(self.channel, paramiko.SSHException):
            if self.drop_on_open:
                self.active = False
            raise self.channel
        return self.channel


class FakeClient:
    def __init__(self, transport: FakeSSH | None) -> None:
        self._transport = transport

    def get_transport(self) -> FakeSSH | None:
        return self._transport

    def close(self) -> None:
        pass


def unconnected(transport: FakeSSH | None) -> SSHTransport:
    """An SSHTransport that skipped __init__ (which would connect) and uses fakes."""
    ssh = SSHTransport.__new__(SSHTransport)
    vars(ssh).update(_host="vm1", _user="admin", _port=22, _client=FakeClient(transport))
    return ssh


def test_no_connection_is_target_lost() -> None:
    with pytest.raises(TargetLost, match="is closed"):
        unconnected(None).run(["uname", "-s"])


def test_inactive_connection_is_target_lost() -> None:
    with pytest.raises(TargetLost):
        unconnected(FakeSSH(active=False)).read_file("/etc/os-release")


def test_session_refused_after_drop_is_target_lost() -> None:
    fake = FakeSSH()
    fake.channel = paramiko.SSHException("socket closed")
    fake.drop_on_open = True
    with pytest.raises(TargetLost, match="was lost"):
        unconnected(fake).run(["uname", "-s"])


def test_session_refused_while_connected_is_not_target_lost() -> None:
    # MaxSessions reached: this one command fails, the target is still there.
    fake = FakeSSH()
    fake.channel = paramiko.SSHException("administratively prohibited")
    with pytest.raises(TransportError, match="refused a new session") as caught:
        unconnected(fake).run(["uname", "-s"])
    assert not isinstance(caught.value, TargetLost)


def test_drop_mid_command_is_not_a_missing_file() -> None:
    fake = FakeSSH()
    fake.channel = FakeChannel(-1, on_close=fake)
    with pytest.raises(TargetLost, match="mid-command"):
        unconnected(fake).read_file("/etc/os-release")


def test_exit_minus_one_on_a_live_connection_is_a_result() -> None:
    # A command killed by a signal also has no exit status; that is not a lost target.
    fake = FakeSSH()
    fake.channel = FakeChannel(-1)
    result = unconnected(fake).run(["uname", "-s"])
    assert result.exit_code == -1
    assert not result.ok


def test_target_lost_is_a_transport_error() -> None:
    # Callers that only know TransportError (the CLI's exit code 2) still catch it.
    assert issubclass(TargetLost, TransportError)
