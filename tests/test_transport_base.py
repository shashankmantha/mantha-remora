import shlex

import pytest

from remora.transport.base import (
    EXACT_ARGUMENTS,
    READ_ONLY_COMMANDS,
    SUBCOMMANDS,
    CommandNotAllowed,
    CommandResult,
    check_command,
    render_command,
)


def test_allowed_command_passes() -> None:
    assert check_command(["uname", "-a"]) == ("uname", "-a")


@pytest.mark.parametrize(
    "argv",
    [
        [],
        ["rm", "-rf", "/"],
        ["/tmp/cat", "/etc/passwd"],
        ["./uname"],
        ["sh", "-c", "uname"],
    ],
)
def test_disallowed_commands_are_refused(argv: list[str]) -> None:
    with pytest.raises(CommandNotAllowed):
        check_command(argv)


def test_allowlist_has_no_shells_or_writers() -> None:
    dangerous = {"sh", "bash", "rm", "mv", "cp", "tee", "dd", "chmod", "chown", "sudo", "env"}
    assert READ_ONLY_COMMANDS.isdisjoint(dangerous)


def test_render_command_keeps_hostile_argument_as_one_word() -> None:
    hostile = "x; rm -rf / #"
    line = render_command(["cat", "--", hostile])
    words = shlex.split(line)
    assert words[-1] == hostile
    assert words[-3:-1] == ["cat", "--"]


def test_render_command_sets_fixed_path_and_locale() -> None:
    words = shlex.split(render_command(["uname"]))
    assert "LC_ALL=C" in words
    assert any(word.startswith("PATH=/usr/local/sbin:") for word in words)


def test_result_ok_reflects_exit_code() -> None:
    passed = CommandResult(("id",), 0, "", "", 0.0)
    failed = CommandResult(("id",), 1, "", "", 0.0)
    assert passed.ok
    assert not failed.ok


def test_sshd_only_as_sshd_t() -> None:
    assert check_command(["sshd", "-T"]) == ("sshd", "-T")


@pytest.mark.parametrize(
    "argv",
    [
        ["sshd"],  # starts a server
        ["sshd", "-D"],
        ["sshd", "-T", "-f", "/tmp/evil_config"],
        ["sshd", "-t"],
    ],
)
def test_sshd_with_other_arguments_is_refused(argv: list[str]) -> None:
    with pytest.raises(CommandNotAllowed, match="may only run as 'sshd -T'"):
        check_command(argv)


def test_exact_argument_programs_are_on_the_allowlist() -> None:
    assert set(EXACT_ARGUMENTS) <= READ_ONLY_COMMANDS


def test_exact_arguments_cannot_be_changed_at_runtime() -> None:
    with pytest.raises(TypeError):
        EXACT_ARGUMENTS["rm"] = frozenset()  # type: ignore[index]


def test_systemctl_list_unit_files_is_allowed() -> None:
    argv = ("systemctl", "list-unit-files", "--type=service,socket,timer", "--no-legend")
    assert check_command(argv) == argv
    assert check_command(argv[:2]) == argv[:2]


@pytest.mark.parametrize(
    "argv",
    [
        ["systemctl"],
        ["systemctl", "stop", "ssh.service"],
        ["systemctl", "disable", "--now", "ssh.service"],
        ["systemctl", "poweroff"],
        ["systemctl", "--no-pager", "list-unit-files"],  # the subcommand must come first
        ["systemctl", "--host=other", "list-unit-files"],
        ["systemctl", "list-unit-files-x"],
        ["systemctl", ""],
    ],
)
def test_other_systemctl_subcommands_are_refused(argv: list[str]) -> None:
    with pytest.raises(CommandNotAllowed, match="may only run with: list-unit-files"):
        check_command(argv)


@pytest.mark.parametrize(
    "arg", ["stop", "ssh.service", "--host=other", "-H", "--root=/mnt", "--type=mount", "--", ""]
)
def test_unlisted_arguments_after_an_allowed_subcommand_are_refused(arg: str) -> None:
    with pytest.raises(CommandNotAllowed, match="'systemctl list-unit-files' may not run with"):
        check_command(["systemctl", "list-unit-files", "--no-pager", arg])


def test_subcommand_programs_are_on_the_allowlist_and_have_one_kind_of_rule() -> None:
    assert set(SUBCOMMANDS) <= READ_ONLY_COMMANDS
    assert set(SUBCOMMANDS).isdisjoint(EXACT_ARGUMENTS)


def test_subcommands_cannot_be_changed_at_runtime() -> None:
    with pytest.raises(TypeError):
        SUBCOMMANDS["rm"] = {}  # type: ignore[index]
    with pytest.raises(TypeError):
        SUBCOMMANDS["systemctl"]["stop"] = frozenset()  # type: ignore[index]
