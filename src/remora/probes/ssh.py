"""SSH server config: the settings the OpenSSH server enforces, and how sure remora is.

There are two ways to read them. The better one is tried first:

1. `sshd -T` prints the effective settings, with Include files, compiled-in defaults
   and the distribution's patches all applied. It has to read the host keys, so in
   practice it works only as root. Settings read this way are OBSERVED.
2. Otherwise remora reads the config files itself and follows sshd's own rules:
   an Include is read where its line stands, the first value for a keyword wins, and
   lines inside a Match block are not global. Settings found this way are DERIVED.
   Keywords in `DEFAULTS` that no file sets get OpenSSH's upstream default, marked
   ASSUMED. Any other keyword the files leave unset is left out.

The files are walked either way, for three things `sshd -T` does not tell you:
which files were read (`config_files`), which ones sshd would read but remora could
not (`unread`), and the Match blocks (`match_blocks`). `sshd -T` with no connection
evaluates no Match block, so a Match block can loosen a setting for some users or
addresses without `settings` showing it.

Values follow `sshd -T`'s shape so rules see the same thing both ways. Keywords are
lowercase, and each value has one entry per line `sshd -T` would print (`AllowUsers a b`
is two entries). Yes/no-style values are lowercase. Two OpenSSH aliases are folded:
ChallengeResponseAuthentication becomes kbdinteractiveauthentication, and
`PermitRootLogin without-password` becomes `prohibit-password`. Other values are
kept exactly as written; `sshd -T` normalizes some of them (ListenAddress gains a
port, for example), and the file walk does not.
"""

from __future__ import annotations

import fnmatch
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime

from remora.probes.base import NotChecked, Probe, ProbeContext
from remora.snapshot import (
    BoolFact,
    Confidence,
    OptionalStrFact,
    Source,
    SSHFacts,
    StrListFact,
    now,
)
from remora.transport import TargetLost, Transport, TransportError

SSHD_DIR = "/etc/ssh"
SSHD_CONFIG = f"{SSHD_DIR}/sshd_config"
SSHD_T: tuple[str, ...] = ("sshd", "-T")

# sshd refuses deeper nesting; remora stops there too, which also ends Include loops.
MAX_INCLUDE_DEPTH = 16

# sshd appends every argument of these, on every line, to one list.
_EACH_ARGUMENT = frozenset(
    {"acceptenv", "allowgroups", "allowusers", "denygroups", "denyusers", "hostcertificate"}
)
# sshd keeps every line of these as its own entry.
_EACH_LINE = frozenset({"hostkey", "listenaddress", "port", "subsystem"})

# Keywords whose values sshd compares without case, and `sshd -T` prints lowercase.
_LOWERCASE_VALUES = frozenset(
    {
        "addressfamily",
        "allowagentforwarding",
        "allowstreamlocalforwarding",
        "allowtcpforwarding",
        "compression",
        "disableforwarding",
        "gatewayports",
        "gssapiauthentication",
        "hostbasedauthentication",
        "ignorerhosts",
        "kbdinteractiveauthentication",
        "kerberosauthentication",
        "passwordauthentication",
        "permitemptypasswords",
        "permitrootlogin",
        "permittty",
        "permittunnel",
        "printmotd",
        "pubkeyauthentication",
        "strictmodes",
        "tcpkeepalive",
        "usedns",
        "usepam",
        "x11forwarding",
        "x11uselocalhost",
    }
)

KEYWORD_ALIASES: Mapping[str, str] = {
    "challengeresponseauthentication": "kbdinteractiveauthentication",
}
_VALUE_ALIASES: Mapping[tuple[str, str], str] = {
    ("permitrootlogin", "without-password"): "prohibit-password",
}

# Upstream OpenSSH defaults (sshd_config(5)) for the security-relevant keywords, used
# only when `sshd -T` failed and no file sets the keyword. They are ASSUMED: a
# distribution can patch a compiled-in default, which only `sshd -T` would show.
DEFAULTS: Mapping[str, tuple[str, ...]] = {
    "addressfamily": ("any",),
    "allowagentforwarding": ("yes",),
    "allowstreamlocalforwarding": ("yes",),
    "allowtcpforwarding": ("yes",),
    "authorizedkeysfile": (".ssh/authorized_keys .ssh/authorized_keys2",),
    "clientalivecountmax": ("3",),
    "clientaliveinterval": ("0",),
    "disableforwarding": ("no",),
    "gatewayports": ("no",),
    "hostbasedauthentication": ("no",),
    "ignorerhosts": ("yes",),
    "kbdinteractiveauthentication": ("yes",),
    "logingracetime": ("120",),
    "loglevel": ("INFO",),
    "maxauthtries": ("6",),
    "maxsessions": ("10",),
    "maxstartups": ("10:30:100",),
    "passwordauthentication": ("yes",),
    "permitemptypasswords": ("no",),
    "permitrootlogin": ("prohibit-password",),
    "permittunnel": ("no",),
    "permituserenvironment": ("no",),
    "port": ("22",),
    "pubkeyauthentication": ("yes",),
    "strictmodes": ("yes",),
    "usepam": ("no",),
    "x11forwarding": ("no",),
}

# A keyword, then whitespace or one `=` (with optional whitespace around it).
_DIRECTIVE = re.compile(r"([^\s=]+)[ \t]*(?:=[ \t]*)?(.*)")
_GLOB_CHARS = frozenset("*?[")


# Reading config lines the way sshd does.


def split_line(line: str) -> tuple[str, list[str]] | None:
    """Split one config line into its lowercase keyword and arguments, as sshd would.

    Returns None for a blank line, a comment, or a line sshd would reject (an
    unterminated quote). Accepts `Keyword value`, `Keyword=value` and `Keyword = value`.
    """
    text = line.strip()
    if not text or text.startswith("#"):
        return None
    match = _DIRECTIVE.fullmatch(text)
    if match is None:
        return None
    try:
        args = split_args(match.group(2))
    except ValueError:
        return None
    return match.group(1).lower(), args


def split_args(text: str) -> list[str]:
    """Split arguments like OpenSSH's argv_split: quotes, backslash escapes, `#` comments.

    A `#` starts a comment only at the start of an argument, so `a#b` is one argument.
    Raises ValueError on an unterminated quote.
    """
    args: list[str] = []
    i, end = 0, len(text)
    while i < end:
        if text[i] in " \t":
            i += 1
            continue
        if text[i] == "#":
            break
        word: list[str] = []
        quote = ""
        while i < end:
            char = text[i]
            nxt = text[i + 1] if i + 1 < end else ""
            if char == "\\" and (nxt in ("'", '"', "\\") or (not quote and nxt == " ")):
                word.append(nxt)
                i += 2
                continue
            if not quote and char in " \t":
                break
            if not quote and char in "'\"":
                quote = char
            elif quote and char == quote:
                quote = ""
            else:
                word.append(char)
            i += 1
        if quote:
            raise ValueError("unterminated quote")
        args.append("".join(word))
    return args


def _normalize(keyword: str, value: str) -> str:
    if keyword in _LOWERCASE_VALUES:
        value = value.lower()
    return _VALUE_ALIASES.get((keyword, value), value)


def _keyword(name: str) -> str:
    name = name.lower()
    return KEYWORD_ALIASES.get(name, name)


# Way 1: sshd -T.


def parse_sshd_t(text: str) -> dict[str, tuple[str, ...]]:
    """Parse `sshd -T` output: one `keyword value` per line; repeated keywords append."""
    settings: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line:
            continue
        name, _, value = line.partition(" ")
        keyword = _keyword(name)
        settings.setdefault(keyword, []).append(_normalize(keyword, value.strip()))
    return {keyword: tuple(values) for keyword, values in settings.items()}


def effective_settings(
    transport: Transport,
) -> tuple[dict[str, tuple[str, ...]] | None, str | None]:
    """Run `sshd -T`. Returns (settings, None), or (None, why it could not be used)."""
    try:
        result = transport.run(SSHD_T)
    except TargetLost:
        raise
    except TransportError as exc:
        return None, str(exc)
    if not result.ok:
        message = next((line.strip() for line in result.stderr.splitlines() if line.strip()), "")
        return None, f"exit code {result.exit_code}" + (f": {message}" if message else "")
    settings = parse_sshd_t(result.stdout)
    if not settings:
        return None, "sshd -T printed no settings"
    return settings, None


# Way 2: the config files.


@dataclass(slots=True)
class Setting:
    """One keyword's value from the files, and the file its first line came from."""

    values: list[str]
    file: str


@dataclass(slots=True)
class ConfigFiles:
    """What walking sshd's config files found."""

    settings: dict[str, Setting] = field(default_factory=dict)
    config_files: list[str] = field(default_factory=list)
    unread: list[str] = field(default_factory=list)
    match_blocks: list[str] = field(default_factory=list)


def walk_config(transport: Transport, path: str = SSHD_CONFIG) -> ConfigFiles:
    """Read the main config file and everything it includes, in sshd's order.

    Never raises for a file it cannot read: that file goes in `unread`. Only
    TargetLost propagates.
    """
    walk = _Walk(transport)
    walk.read(path, in_match=False, depth=0)
    return walk.found


class _Walk:
    def __init__(self, transport: Transport) -> None:
        self.transport = transport
        self.found = ConfigFiles()

    def read(self, path: str, *, in_match: bool, depth: int) -> None:
        try:
            data = self.transport.read_file(path)
        except TargetLost:
            raise
        except TransportError:
            data = None
        if data is None:
            self.found.unread.append(path)
            return
        self.found.config_files.append(path)
        for raw in data.decode("utf-8", errors="replace").splitlines():
            parsed = split_line(raw)
            if parsed is None:
                continue
            keyword, args = parsed
            if keyword == "match":
                # `Match all` ends a Match block; any other Match starts one, to the
                # end of this file.
                in_match = [arg.lower() for arg in args] != ["all"]
                if in_match:
                    self.found.match_blocks.append(" ".join(args))
            elif keyword == "include":
                for pattern in args:
                    self.include(pattern, in_match=in_match, depth=depth + 1)
            elif args and not in_match:
                self.set(_keyword(keyword), args, path)

    def include(self, pattern: str, *, in_match: bool, depth: int) -> None:
        if not pattern.startswith("/"):
            pattern = f"{SSHD_DIR}/{pattern}"
        directory, _, name = pattern.rpartition("/")
        directory = directory or "/"
        # A glob in a directory name is legal but rare; remora only lists one directory.
        if depth > MAX_INCLUDE_DEPTH or _GLOB_CHARS.intersection(directory):
            self.found.unread.append(pattern)
            return
        entries = self.list_dir(directory)
        if entries is None:
            self.found.unread.append(pattern)
            return
        # Like glob(3): sorted, and `*` does not match a leading dot.
        for entry in sorted(entries):
            if entry.startswith(".") and not name.startswith("."):
                continue
            if fnmatch.fnmatchcase(entry, name):
                self.read(f"{directory.rstrip('/')}/{entry}", in_match=in_match, depth=depth)

    def list_dir(self, directory: str) -> list[str] | None:
        """Names in a directory; [] if it does not exist; None if it cannot be listed."""
        try:
            result = self.transport.run(("ls", "-1A", "--", directory))
        except TargetLost:
            raise
        except TransportError:
            return None
        if result.ok:
            return [line for line in result.stdout.splitlines() if line]
        if "No such file or directory" in result.stderr:
            return []
        return None

    def set(self, keyword: str, args: list[str], path: str) -> None:
        values = [_normalize(keyword, arg) for arg in args]
        entries = values if keyword in _EACH_ARGUMENT else [" ".join(values)]
        existing = self.found.settings.get(keyword)
        if existing is None:
            self.found.settings[keyword] = Setting(entries, path)
        elif keyword in _EACH_ARGUMENT or keyword in _EACH_LINE:
            existing.values.extend(entries)
        # Any other keyword: the first value wins and later lines are ignored.


# The snapshot section.


def ssh_facts(
    effective: Mapping[str, tuple[str, ...]] | None,
    effective_error: str | None,
    files: ConfigFiles,
    collected_at: datetime,
) -> SSHFacts:
    """Build the `ssh` section, with provenance on every fact."""
    at = collected_at
    command = Source(kind="command", location=" ".join(SSHD_T))
    main = Source(kind="file", location=SSHD_CONFIG)
    observed = Confidence.OBSERVED

    settings: dict[str, StrListFact] = {}
    if effective is not None:
        for keyword, values in effective.items():
            settings[keyword] = StrListFact(
                value=values, source=command, confidence=observed, collected_at=at
            )
    else:
        for keyword, setting in files.settings.items():
            settings[keyword] = StrListFact(
                value=tuple(setting.values),
                source=Source(kind="file", location=setting.file),
                confidence=Confidence.DERIVED,
                collected_at=at,
            )
        for keyword, values in DEFAULTS.items():
            settings.setdefault(
                keyword,
                StrListFact(
                    value=values, source=main, confidence=Confidence.ASSUMED, collected_at=at
                ),
            )

    def file_list(values: list[str]) -> StrListFact:
        return StrListFact(value=tuple(values), source=main, confidence=observed, collected_at=at)

    return SSHFacts(
        effective=BoolFact(
            value=effective is not None, source=command, confidence=observed, collected_at=at
        ),
        effective_error=OptionalStrFact(
            value=effective_error, source=command, confidence=observed, collected_at=at
        ),
        settings=dict(sorted(settings.items())),
        config_files=file_list(files.config_files),
        unread=file_list(files.unread),
        match_blocks=file_list(files.match_blocks),
    )


class SSHProbe(Probe):
    """The registered SSH probe: fills the snapshot's `ssh` section."""

    name = "ssh"
    section = SSHFacts

    def collect(self, ctx: ProbeContext) -> SSHFacts:
        effective, error = effective_settings(ctx.transport)
        files = walk_config(ctx.transport)
        if effective is None and SSHD_CONFIG not in files.config_files:
            raise NotChecked(f"no readable {SSHD_CONFIG}, and sshd -T failed ({error})")
        return ssh_facts(effective, error, files, now())
