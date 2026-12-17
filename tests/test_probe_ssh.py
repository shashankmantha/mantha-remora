"""The SSH server config probe: effective settings from sshd -T, else from the config files.

The Ubuntu fixtures (tests/fixtures/machines/ubuntu-26.04 and tests/fixtures/sshd-T/)
are hand-written to match an Ubuntu 26.04 VM with cloud-init's password drop-in.
Replace them with real copies from the lab VM.
"""

from __future__ import annotations

import json
from datetime import UTC, datetime
from typing import Any

import jsonschema
import pytest

from fakes import FIXTURES, Commands, FakeTransport, ls_command, machine, os_release, result
from remora.probes.base import NotChecked, ProbeContext
from remora.probes.ssh import (
    DEFAULTS,
    SSHD_CONFIG,
    SSHD_T,
    SSHProbe,
    parse_sshd_t,
    split_args,
    split_line,
    walk_config,
)
from remora.scan import run_scan
from remora.snapshot import Confidence, ProbeStatus, SSHFacts, dumps, json_schema, loads
from remora.transport import CommandResult, TargetLost, TransportError

T0 = datetime(2026, 12, 14, 18, 0, 0, tzinfo=UTC)
DROP_IN = "/etc/ssh/sshd_config.d/50-cloud-init.conf"
SSHD_T_UBUNTU = (FIXTURES / "sshd-T" / "ubuntu-26.04").read_text()
NO_HOSTKEYS = result(SSHD_T, exit_code=1, stderr="sshd: no hostkeys available -- exiting.\n")


def collect(transport: FakeTransport) -> SSHFacts:
    return SSHProbe().collect(ProbeContext(transport=transport, sections={}))


def ubuntu(
    sshd_t: CommandResult | TransportError,
    files: dict[str, bytes | TransportError | None] | None = None,
) -> FakeTransport:
    """The Ubuntu fixture machine with sshd -T faked. `files` replaces files; None removes one.

    A removed file is still listed by `ls`, the way a root-only file looks to a non-root scan.
    """
    tree, commands = machine("ubuntu-26.04")
    for path, data in (files or {}).items():
        tree.pop(path, None)
        if data is not None:
            tree[path] = data
    commands[SSHD_T] = sshd_t
    return FakeTransport(tree, commands=commands)


def config(
    main: str, extra: dict[str, str] | None = None, commands: Commands | None = None
) -> FakeTransport:
    """A machine with only these config files, sshd -T failing as a non-root user would.

    Every directory holding a file can be listed.
    """
    files: dict[str, bytes | TransportError] = {SSHD_CONFIG: main.encode()}
    for path, text in (extra or {}).items():
        files[path] = text.encode()
    listings: dict[str, list[str]] = {}
    for path in files:
        directory, _, name = path.rpartition("/")
        listings.setdefault(directory, []).append(name)
    canned: dict[tuple[str, ...], CommandResult | TransportError] = {
        ls_command(d): result(ls_command(d), "".join(f"{n}\n" for n in names))
        for d, names in listings.items()
    }
    canned[SSHD_T] = NO_HOSTKEYS
    canned.update(commands or {})
    return FakeTransport(files, commands=canned)


def values(facts: SSHFacts, keyword: str) -> tuple[str, ...]:
    return facts.settings[keyword].value


# Splitting lines the way sshd does.


@pytest.mark.parametrize(
    ("line", "expected"),
    [
        ("PasswordAuthentication yes", ("passwordauthentication", ["yes"])),
        ("PasswordAuthentication=no", ("passwordauthentication", ["no"])),
        ("Port = 2222", ("port", ["2222"])),
        ("  AcceptEnv LANG LC_*  # comment", ("acceptenv", ["LANG", "LC_*"])),
        ('Banner "/etc/my banner"', ("banner", ["/etc/my banner"])),
        (
            "Subsystem\tsftp\t/usr/lib/openssh/sftp-server",
            ("subsystem", ["sftp", "/usr/lib/openssh/sftp-server"]),
        ),
        ("ForceCommand echo a#b", ("forcecommand", ["echo", "a#b"])),
        (r"Banner /etc/a\ b", ("banner", ["/etc/a b"])),
        ("", None),
        ("# PermitRootLogin yes", None),
        ('Banner "unterminated', None),
    ],
)
def test_split_line(line: str, expected: tuple[str, list[str]] | None) -> None:
    assert split_line(line) == expected


def test_split_args_single_quotes_and_escaped_quote() -> None:
    assert split_args('\'a b\' "c\\"d"') == ["a b", 'c"d']


# Way 1: sshd -T.


def test_parse_sshd_t_repeats_append_and_aliases_fold() -> None:
    settings = parse_sshd_t(SSHD_T_UBUNTU)
    assert settings["acceptenv"] == ("LANG", "LC_*", "COLORTERM", "NO_COLOR")
    assert settings["listenaddress"] == ("[::]:22", "0.0.0.0:22")
    assert settings["permitrootlogin"] == ("prohibit-password",)  # printed as without-password
    assert settings["authorizedkeysfile"] == (".ssh/authorized_keys .ssh/authorized_keys2",)


def test_effective_settings_as_root() -> None:
    facts = collect(ubuntu(result(SSHD_T, SSHD_T_UBUNTU)))
    assert facts.effective.value is True
    assert facts.effective_error.value is None
    setting = facts.settings["passwordauthentication"]
    assert setting.value == ("yes",)
    assert setting.confidence is Confidence.OBSERVED
    assert setting.source.kind == "command"
    assert setting.source.location == "sshd -T"
    # The files are still walked, for what sshd -T does not say.
    assert facts.config_files.value == (SSHD_CONFIG, DROP_IN)
    assert facts.unread.value == ()
    assert facts.match_blocks.value == ()


def test_files_agree_with_sshd_t_where_they_set_a_value() -> None:
    effective = collect(ubuntu(result(SSHD_T, SSHD_T_UBUNTU)))
    derived = collect(ubuntu(NO_HOSTKEYS))
    set_by_files = [k for k, f in derived.settings.items() if f.confidence is Confidence.DERIVED]
    assert len(set_by_files) == 7
    for keyword in set_by_files:
        assert values(derived, keyword) == values(effective, keyword), keyword


def test_defaults_agree_with_sshd_t_where_ubuntu_does_not_patch_them() -> None:
    effective = collect(ubuntu(result(SSHD_T, SSHD_T_UBUNTU)))
    derived = collect(ubuntu(NO_HOSTKEYS))
    for keyword in DEFAULTS:
        if derived.settings[keyword].confidence is Confidence.ASSUMED:
            assert values(derived, keyword) == values(effective, keyword), keyword


@pytest.mark.parametrize(
    ("sshd_t", "error"),
    [
        (NO_HOSTKEYS, "exit code 1: sshd: no hostkeys available -- exiting."),
        (
            result(
                SSHD_T, exit_code=255, stderr="Missing privilege separation directory: /run/sshd\n"
            ),
            "exit code 255: Missing privilege separation directory: /run/sshd",
        ),
        (
            result(SSHD_T, exit_code=127, stderr="sshd: command not found\n"),
            "sshd: command not found",
        ),
        (result(SSHD_T, exit_code=1), "exit code 1"),
        (result(SSHD_T, ""), "sshd -T printed no settings"),
        (TransportError("sshd timed out after 30s"), "sshd timed out after 30s"),
    ],
)
def test_falls_back_to_files_and_says_why(
    sshd_t: CommandResult | TransportError, error: str
) -> None:
    facts = collect(ubuntu(sshd_t))
    assert facts.effective.value is False
    assert facts.effective_error.value is not None
    assert error in facts.effective_error.value


# Way 2: the config files.


def test_cloud_init_drop_in_wins_over_the_main_file() -> None:
    # The Include sits at the top, and the first value wins: a classic surprise.
    main = "Include /etc/ssh/sshd_config.d/*.conf\nPasswordAuthentication no\n"
    facts = collect(config(main, {DROP_IN: "PasswordAuthentication yes\n"}))
    setting = facts.settings["passwordauthentication"]
    assert setting.value == ("yes",)
    assert setting.confidence is Confidence.DERIVED
    assert setting.source.location == DROP_IN


def test_ubuntu_files_mode() -> None:
    facts = collect(ubuntu(NO_HOSTKEYS))
    assert facts.settings["passwordauthentication"].source.location == DROP_IN
    assert values(facts, "kbdinteractiveauthentication") == ("no",)
    assert values(facts, "acceptenv") == ("LANG", "LC_*", "COLORTERM", "NO_COLOR")
    assert values(facts, "subsystem") == ("sftp /usr/lib/openssh/sftp-server",)


def test_unset_keywords_get_assumed_defaults() -> None:
    facts = collect(ubuntu(NO_HOSTKEYS))
    setting = facts.settings["permitrootlogin"]
    assert setting.value == ("prohibit-password",)
    assert setting.confidence is Confidence.ASSUMED
    assert setting.source.location == SSHD_CONFIG
    assert "ciphers" not in facts.settings  # no default is assumed for it


def test_root_only_drop_in_is_reported_unread() -> None:
    # cloud-init writes its drop-in 0600, so a non-root scan sees the name, not the text.
    facts = collect(ubuntu(NO_HOSTKEYS, {DROP_IN: None}))
    assert facts.unread.value == (DROP_IN,)
    assert facts.config_files.value == (SSHD_CONFIG,)
    assert facts.settings["passwordauthentication"].confidence is Confidence.ASSUMED


def test_too_large_file_is_unread_not_fatal() -> None:
    error = TransportError(f"{DROP_IN} is larger than 1048576 bytes")
    facts = collect(ubuntu(NO_HOSTKEYS, {DROP_IN: error}))
    assert facts.unread.value == (DROP_IN,)


def test_first_value_wins_and_aliases_fold() -> None:
    main = (
        "PermitRootLogin Without-Password\n"
        "PermitRootLogin yes\n"
        "ChallengeResponseAuthentication No\n"
    )
    facts = collect(config(main))
    assert values(facts, "permitrootlogin") == ("prohibit-password",)
    assert values(facts, "kbdinteractiveauthentication") == ("no",)
    assert "challengeresponseauthentication" not in facts.settings


def test_values_keep_case_unless_sshd_ignores_it() -> None:
    facts = collect(config("X11Forwarding YES\nBanner /etc/Issue.NET\nLogLevel VERBOSE\n"))
    assert values(facts, "x11forwarding") == ("yes",)
    assert values(facts, "banner") == ("/etc/Issue.NET",)
    assert values(facts, "loglevel") == ("VERBOSE",)


def test_list_keywords_accumulate() -> None:
    main = "AllowUsers alice bob\nAllowUsers carol\nPort 22\nPort 2222\nAuthorizedKeysFile a b\n"
    facts = collect(config(main))
    assert values(facts, "allowusers") == ("alice", "bob", "carol")
    assert values(facts, "port") == ("22", "2222")
    assert values(facts, "authorizedkeysfile") == ("a b",)


def test_match_blocks_are_listed_not_applied() -> None:
    main = (
        "PasswordAuthentication no\n"
        "Match User deploy Address 10.0.0.0/8\n"
        "  PasswordAuthentication yes\n"
        "  PermitRootLogin yes\n"
        "Match all\n"
        "X11Forwarding no\n"
    )
    facts = collect(config(main))
    assert facts.match_blocks.value == ("User deploy Address 10.0.0.0/8",)
    assert values(facts, "passwordauthentication") == ("no",)
    assert facts.settings["permitrootlogin"].confidence is Confidence.ASSUMED
    assert facts.settings["x11forwarding"].confidence is Confidence.DERIVED


def test_include_inside_a_match_block_is_not_global() -> None:
    main = "Match Group admins\nInclude /etc/ssh/admins.conf\n"
    facts = collect(config(main, {"/etc/ssh/admins.conf": "PermitRootLogin yes\n"}))
    assert facts.config_files.value == (SSHD_CONFIG, "/etc/ssh/admins.conf")
    assert facts.settings["permitrootlogin"].confidence is Confidence.ASSUMED


def test_match_in_an_included_file_ends_with_that_file() -> None:
    main = "Include /etc/ssh/a.conf\nPermitRootLogin no\n"
    facts = collect(config(main, {"/etc/ssh/a.conf": "Match User x\nX11Forwarding yes\n"}))
    assert values(facts, "permitrootlogin") == ("no",)
    assert facts.settings["x11forwarding"].confidence is Confidence.ASSUMED


def test_include_is_sorted_relative_and_skips_dotfiles() -> None:
    extra = {
        "/etc/ssh/conf.d/20-b.conf": "Port 2\n",
        "/etc/ssh/conf.d/10-a.conf": "Port 1\n",
        "/etc/ssh/conf.d/.hidden.conf": "Port 3\n",
        "/etc/ssh/conf.d/notes.txt": "Port 4\n",
    }
    facts = collect(config("Include conf.d/*.conf\n", extra))
    assert values(facts, "port") == ("1", "2")
    assert facts.config_files.value == (
        SSHD_CONFIG,
        "/etc/ssh/conf.d/10-a.conf",
        "/etc/ssh/conf.d/20-b.conf",
    )


def test_include_of_a_missing_directory_is_not_a_gap() -> None:
    missing = ls_command("/etc/ssh/nope")
    commands = {
        missing: result(
            missing,
            exit_code=2,
            stderr="ls: cannot access '/etc/ssh/nope': No such file or directory\n",
        )
    }
    facts = collect(config("Include /etc/ssh/nope/*.conf\n", commands=commands))
    assert facts.unread.value == ()


@pytest.mark.parametrize(
    "listing",
    [
        result(
            ls_command("/etc/ssh/private"),
            exit_code=2,
            stderr="ls: cannot open directory '/etc/ssh/private': Permission denied\n",
        ),
        TransportError("ls timed out after 30s"),
    ],
)
def test_include_that_cannot_be_listed_is_a_gap(listing: CommandResult | TransportError) -> None:
    commands = {ls_command("/etc/ssh/private"): listing}
    facts = collect(config("Include /etc/ssh/private/*.conf\n", commands=commands))
    assert facts.unread.value == ("/etc/ssh/private/*.conf",)


def test_glob_in_a_directory_name_is_a_gap() -> None:
    facts = collect(config("Include /etc/ssh/*/x.conf\n"))
    assert facts.unread.value == ("/etc/ssh/*/x.conf",)


def test_include_loop_stops_at_the_depth_limit() -> None:
    facts = collect(config("Include /etc/ssh/sshd_config\n"))
    assert facts.unread.value == ("/etc/ssh/sshd_config",)
    assert len(facts.config_files.value) == 17


def test_lost_connection_during_the_walk_propagates() -> None:
    commands = {ls_command("/etc/ssh/sshd_config.d"): TargetLost("connection lost")}
    transport = config("Include /etc/ssh/sshd_config.d/*.conf\n", commands=commands)
    with pytest.raises(TargetLost):
        walk_config(transport)


def test_lost_connection_during_sshd_t_propagates() -> None:
    with pytest.raises(TargetLost):
        collect(ubuntu(TargetLost("connection lost")))


# Not checked, and the edges around it.


def test_no_sshd_and_no_config_is_not_checked() -> None:
    with pytest.raises(NotChecked, match=r"no readable /etc/ssh/sshd_config, and sshd -T failed"):
        collect(FakeTransport({}))


def test_sshd_t_works_even_when_the_main_file_is_unreadable() -> None:
    facts = collect(FakeTransport({}, commands={SSHD_T: result(SSHD_T, SSHD_T_UBUNTU)}))
    assert facts.effective.value is True
    assert facts.unread.value == (SSHD_CONFIG,)


def test_probe_only_runs_allowed_commands() -> None:
    transport = ubuntu(NO_HOSTKEYS)
    collect(transport)
    assert transport.ran == [SSHD_T, ls_command("/etc/ssh/sshd_config.d")]


# Through the runner to a snapshot.


def as_json(text: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads(text)
    return data


@pytest.mark.parametrize("sshd_t", [result(SSHD_T, SSHD_T_UBUNTU), NO_HOSTKEYS])
def test_snapshot_with_ssh_validates_and_round_trips(sshd_t: CommandResult) -> None:
    snapshot = run_scan(ubuntu(sshd_t, {"/etc/os-release": os_release("ubuntu-26.04")}))
    assert snapshot.probes["ssh"].status is ProbeStatus.OK
    assert snapshot.ssh is not None
    text = dumps(snapshot)
    jsonschema.Draft202012Validator(json_schema()).validate(as_json(text))
    assert loads(text) == snapshot
    for name, fact in as_json(text)["ssh"]["settings"].items():
        assert set(fact) == {"value", "source", "collected_at", "confidence"}, name


def test_snapshot_records_ssh_not_checked() -> None:
    snapshot = run_scan(FakeTransport({"/etc/os-release": os_release("debian-13")}))
    assert snapshot.ssh is None
    assert snapshot.probes["ssh"].status is ProbeStatus.NOT_CHECKED
    assert snapshot.probes["os"].status is ProbeStatus.OK
