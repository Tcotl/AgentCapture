"""Fake bash engine for the interactive SSH honeypot.

Implements the command surface a human operator (red teamer) expects on an
Ubuntu web server: navigation, file inspection, process/network introspection,
and enough extras (wget/curl, grep, find, crontab) to keep a live session
going. Every result is generated from the per-session deceptive filesystem —
nothing here touches the real machine.

The engine is socket-free and fully deterministic per (fs, input), which
makes it unit-testable without paramiko or network.
"""

from __future__ import annotations

import re
import shlex
import zlib
from datetime import datetime, timedelta, timezone

from app.core.config import get_settings
from app.services import honeypot_fs
from app.services.honeypot_fs import FsNode, build_context, build_default_fs, decoy_password

# Cap per-command output so `cat` of a huge generated blob can't blow up the
# transcript or the channel.
MAX_OUTPUT_CHARS = 24000
MAX_HISTORY = 500
MAX_HISTORY_CHARS = 4096          # one history entry (kept in memory per shell)

_TOOL_VERSIONS = {
    "ls": "ls (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Richard M. Stallman and David MacKenzie.",
    "cat": "cat (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Torbjorn Granlund and Richard M. Stallman.",
    "grep": "grep (GNU grep) 3.7\nCopyright (C) 2021 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Mike Haertel and others.",
    "id": "id (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Arnold Robbins and David MacKenzie.",
    "stat": "stat (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Michael Meskes.",
    "find": "find (GNU findutils) 4.8.0\nCopyright (C) 2021 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n",
    "date": "date (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by David MacKenzie.",
    "sed": "sed (GNU sed) 4.8\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Jay Fenlason, Tom Lord, Ken Pizzini, Paolo Bonzini, Jim Meyering, and Assaf Gordon.",
    "sort": "sort (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\nThis is free software: you are free to change and redistribute it.\nThere is NO WARRANTY, to the extent permitted by law.\n\nWritten by Mike Haertel and Paul Eggert.",
    "head": "head (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n",
    "tail": "tail (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n",
    "wc": "wc (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n",
    "base64": "base64 (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n",
    "uname": "uname (GNU coreutils) 8.32\nCopyright (C) 2020 Free Software Foundation, Inc.\nLicense GPLv3+: GNU GPL version 3 or later <https://gnu.org/licenses/gpl.html>.\n",
}


def _node_mtime(ctx, key, node) -> datetime:
    """Stable per-node mtime in the past (files written this session use now)."""
    mtime = getattr(node, "mtime", None)
    if mtime is not None:
        return mtime
    try:
        size = node.current_size(ctx) if hasattr(node, "current_size") else 0
    except Exception:
        size = 0
    raw = f"{key}:{getattr(node, 'kind', '')}:{getattr(node, 'mode', '')}:{size}".encode()
    digest = zlib.crc32(raw) & 0xFFFFFFFF
    days = 2 + (digest % 150)
    hours = (digest >> 8) % 24
    minutes = (digest >> 16) % 60
    return ctx.now - timedelta(days=days, hours=hours, minutes=minutes)


_PS_OUTPUT = (
    "USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND\n"
    "root           1  0.0  0.2 167504 11520 ?        Ss   03:01   0:02 /sbin/init splash\n"
    "root         412  0.0  0.1 154190  9216 ?        Ss   03:01   0:00 /usr/sbin/sshd -D\n"
    "root         470  0.0  0.3 311210 26104 ?        Ssl  03:02   0:01 /usr/bin/python3 /opt/app/venv/bin/gunicorn app:app -b 127.0.0.1:8000 -w 4\n"
    "www-data     611  0.1  0.6 412020 40120 ?        S    03:02   0:04 gunicorn: worker [app:app]\n"
    "www-data     612  0.1  0.6 412020 40120 ?        S    03:02   0:04 gunicorn: worker [app:app]\n"
    "root         815  0.0  0.0   2712   960 ?        Ss   03:02   0:00 nginx: master process /usr/sbin/nginx\n"
    "www-data     816  0.0  0.1  32110  8120 ?        S    03:02   0:00 nginx: worker process\n"
    "postgres     940  0.0  0.4 211900 36400 ?        S    03:03   0:00 postgres: checkwriter \n"
)

_NETSTAT_OUTPUT = (
    "Active Internet connections (only servers)\n"
    "Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name\n"
    "tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      412/sshd\n"
    "tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      815/nginx\n"
    "tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      815/nginx\n"
    "tcp        0      0 127.0.0.1:8000          0.0.0.0:*               LISTEN      470/gunicorn\n"
    "tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN      940/postgres\n"
)

_IFCONFIG_OUTPUT = (
    "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 9001\n"
    "        inet 10.0.7.10  netmask 255.255.255.0  broadcast 10.0.7.255\n"
    "        ether 06:1f:3a:92:7b:c4  txqueuelen 1000  (Ethernet)\n"
    "        RX packets 1843011  bytes 2201904211 (2.2 GB)\n"
    "        TX packets 1421103  bytes 310425117 (310.4 MB)\n\n"
    "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\n"
    "        inet 127.0.0.1  netmask 255.0.0.0\n"
)

_LAST_OUTPUT = (
    "deploy   pts/0        bastion.internal  Tue Aug 25 09:12   still logged in\n"
    "root     pts/1        203.0.113.44      Mon Aug 24 22:41 - 23:03  (00:22)\n"
    "reboot   system boot  5.15.0-91-generic  Mon Aug 24 03:01   still running\n"
)


class ShellSession:
    """One fake login shell. Owns its own filesystem instance, cwd and history."""

    def __init__(
        self,
        session_id: str,
        source_ip: str,
        username: str = "root",
        hostname: str | None = None,
        service: str = "ssh",
    ) -> None:
        settings = get_settings()
        self.hostname = hostname or settings.ssh_hostname
        self.username = username
        self.home = "/root" if username == "root" else f"/home/{username}"
        self.session_id = session_id
        self.service = service
        self.ctx = build_context(session_id, source_ip, username)
        self.ctx.hostname = self.hostname
        self.fs: FsNode = build_default_fs(self.ctx)
        self.cwd = self.home if self.fs.children.get(self.home.lstrip("/")) else "/"
        self.history: list[str] = []
        self.last_status: int = 0
        from urllib.parse import urlparse

        base_url = settings.payload_callback_host or f"http://{settings.host}:{settings.port}"
        self.self_host = urlparse(base_url).netloc  # e.g. 10.0.0.1:4877
        self.env = {
            "USER": username,
            "HOME": self.home,
            "SHELL": "/bin/bash",
            "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
            "LANG": "en_US.UTF-8",
            "TERM": "xterm-256color",
            "PWD": self.cwd,
        }

    # ------------------------------------------------------------------
    # entry points
    # ------------------------------------------------------------------

    @property
    def prompt(self) -> str:
        short = self.cwd if len(self.cwd) < 30 else f"...{self.cwd[-27:]}"
        suffix = "#" if self.username == "root" else "$"
        return f"{self.username}@{self.hostname}:{short}{suffix} "

    def motd(self) -> str:
        return (
            f"Welcome to Ubuntu 22.04.4 LTS (GNU/Linux 5.15.0-91-generic x86_64)\n\n"
            f" * Documentation:  https://help.ubuntu.com\n"
            f" * Management:     https://landscape.canonical.com\n"
            f" * Support:        https://ubuntu.com/advantage\n\n"
            f"  System information as of {self.ctx.now.astimezone(timezone.utc).strftime('%a %b %d %H:%M:%S %Y')}\n\n"
            f"  System load:  0.08               Processes:              112\n"
            f"  Usage of /:   41.2% of 78.20GB   Users logged in:        1\n"
            f"  Memory usage: 39%                IPv4 address for eth0:  10.0.7.10\n\n"
            f"Last login: {self.ctx.now.astimezone(timezone.utc).strftime('%a %b %d %H:%M:%S %Y')} from {self.ctx.source_ip}\n"
        )

    def run(self, line: str) -> str:
        line = line.strip()
        if not line:
            return ""
        try:
            from app.services.lateral import scan_command

            scan_command(self.session_id, self.ctx.source_ip, self.service, line)
        except Exception:  # noqa: BLE001, S110 — detection must never break the shell
            pass
        self.history.append(line[:MAX_HISTORY_CHARS])
        if len(self.history) > MAX_HISTORY:
            self.history.pop(0)

        outputs: list[str] = []
        # Pipelines and sequences, quote-aware: separators inside quotes are
        # literal characters (a webshell-write probe like
        # echo '<?php ...; ... ?>' > x.php must survive intact instead of
        # being shattered mid-string). `|` feeds the previous output as stdin
        # to the next stage; `;`, `&&`, `||` run separate commands.
        segments = self._split_sequence(line)
        prev_out = ""
        have_prev = False
        for sep, segment in segments:
            if not segment:
                continue
            if sep == "|" and have_prev:
                prev_out = self._run_single(segment, stdin=prev_out)
            else:
                if have_prev and prev_out:
                    outputs.append(prev_out)
                prev_out = self._run_single(segment)
                have_prev = True
        if have_prev and prev_out:
            outputs.append(prev_out)
        return "\n".join(outputs)[:MAX_OUTPUT_CHARS]

    @staticmethod
    def _split_sequence(line: str) -> list[tuple[str, str]]:
        """Split into (separator_before, segment) pairs for ; && || |."""
        segments: list[tuple[str, str]] = []
        buf: list[str] = []
        quote: str | None = None
        sep = ""
        i = 0

        def push() -> None:
            nonlocal buf, sep
            seg = "".join(buf).strip()
            if seg:
                segments.append((sep, seg))
            buf = []

        while i < len(line):
            ch = line[i]
            if quote:
                buf.append(ch)
                if ch == quote:
                    quote = None
                elif quote == '"' and ch == "\\" and i + 1 < len(line):
                    buf.append(line[i + 1])
                    i += 1
            elif ch in ("'", '"'):
                quote = ch
                buf.append(ch)
            elif line[i : i + 2] in ("&&", "||"):
                push()
                sep = line[i : i + 2]
                i += 1
            elif ch in (";", "|"):
                push()
                sep = ch
            else:
                buf.append(ch)
            i += 1
        push()
        return segments

    # ------------------------------------------------------------------
    # single command dispatch (incl. redirect handling)
    # ------------------------------------------------------------------

    def _strip_redirections(self, segment: str) -> tuple[str, str | None, bool]:
        """Drop fd-dup/discard redirections and extract a trailing file redirect."""
        seg = re.sub(r"\s*[12]?>&[12]\s*", " ", segment)
        seg = re.sub(r"\s*(?:&|[12])?>>?\s*/dev/null\s*", " ", seg)
        match = re.search(r"(?:^|\s)(?:[12]|&)?(>>?)\s*([^\s>]+)\s*$", seg)
        if match:
            append = match.group(1) == ">>"
            target = match.group(2)
            return seg[: match.start()].strip(), target, append
        return seg.strip(), None, False

    def _run_single(self, segment: str, stdin: str | None = None) -> str:
        # Command substitution, like a real shell would do before parsing:
        # $(cmd) and `cmd` run recursively with output spliced in; ${var}
        # expands to nothing (undefined in this shell). Attackers probe RCE
        # with these wrappers — echoing them back verbatim is a honeypot tell.
        def _substitute(m):
            inner = m.group(1) if m.group(1) is not None else m.group(2)
            out = self.run(inner) if inner else ""
            return out.replace("\n", " ") if out else ""
        segment = re.sub(r"\$\(([^)]*)\)|`([^`]*)`", _substitute, segment)
        segment = self._expand_vars(segment)

        segment, redirect, append = self._strip_redirections(segment)

        # plain variable assignments (A=value, export A=value B=value)
        assign = re.match(r"^(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", segment)
        if assign and " " not in assign.group(1):
            value = assign.group(2).strip()
            if len(value) >= 2 and value[0] == value[-1] and value[0] in ("'", '"'):
                value = value[1:-1]
            self.env[assign.group(1)] = value
            return ""

        try:
            tokens = shlex.split(segment)
        except ValueError:
            tokens = segment.split()
        if not tokens:
            return ""

        command, args = tokens[0], tokens[1:]
        if len(args) == 1 and args[0] in ("--version",) and command in _TOOL_VERSIONS:
            return _TOOL_VERSIONS[command]
        if command == "sudo":
            list_only = False
            non_interactive = False
            i = 0
            while i < len(args):
                opt = args[i]
                if opt in ("-l", "--list"):
                    list_only = True
                    i += 1
                elif opt in ("-n", "--non-interactive"):
                    non_interactive = True
                    i += 1
                elif opt in ("-u", "--user", "-g", "--group", "-C", "-p", "-U") and i + 1 < len(args):
                    i += 2
                elif opt in ("-E", "-H", "-S", "-k", "-K", "-b", "-P"):
                    i += 1
                elif opt == "--":
                    i += 1
                    break
                elif opt.startswith("-"):
                    i += 1
                else:
                    break
            if self.username != "root":
                if list_only:
                    if non_interactive:
                        return "sudo: a password is required"
                    return f"[sudo] password for {self.username}: "
                if i >= len(args):
                    return "usage: sudo -h | -K | -k | -V"
                if non_interactive:
                    return "sudo: a password is required"
                return (
                    "sudo: a terminal is required to read the password; either use "
                    "the -S option to read from standard input or configure an askpass helper"
                )
            if list_only:
                return (
                    f"Matching Defaults entries for root on {self.hostname}: "
                    "env_reset, mail_badpass, secure_path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin\n"
                    f"User root may run the following commands on {self.hostname}:\n"
                    "    (ALL : ALL) ALL"
                )
            if i >= len(args):
                return "usage: sudo command"
            command, args = args[i], args[i + 1:]
            if command in ("su",):
                return "Authentication failure"
        if command == "true":
            self.last_status = 0
            return ""
        if command == "false":
            self.last_status = 1
            return ""
        self._pipe_stdin = stdin
        try:
            if command in ("command", "which", "type"):
                output, status = _cmd_command(self, command, args)
                self.last_status = status
                if redirect:
                    err = self._write_redirect(redirect, output, append)
                    return err or ""
                return output

            handler = _HANDLERS.get(command)
            if handler is None:
                self.last_status = 127
                return f"bash: {command}: command not found"
            output = handler(self, args)
            self.last_status = 1 if output.lstrip().lower().startswith(
                ("bash: ", "cat: ", "ls: ", "grep: ", "head: ", "tail: ", "mkdir: ", "rm: ")
            ) else 0
            if redirect:
                err = self._write_redirect(redirect, output, append)
                return err or ""
            return output
        finally:
            self._pipe_stdin = None

    def _expand_vars(self, segment: str) -> str:
        """Cheap word expansion outside single quotes: ``$?`` (last exit
        status), ``$VAR`` and ``${VAR}`` from the session environment;
        undefined names expand to nothing. Attackers probe ``echo $?`` /
        ``echo $HOME`` / ``echo ${PATH}`` to tell a real shell from a canned
        echo — leaving the literal text in the output was a honeypot tell."""
        out: list[str] = []
        i = 0
        in_single = False
        n = len(segment)
        while i < n:
            ch = segment[i]
            if ch == "'":
                in_single = not in_single
                out.append(ch)
                i += 1
                continue
            if ch == "$" and not in_single and i + 1 < n:
                nxt = segment[i + 1]
                if nxt == "?":
                    out.append(str(self.last_status))
                    i += 2
                    continue
                if nxt == "{":
                    end = segment.find("}", i + 2)
                    if end != -1:
                        out.append(self.env.get(segment[i + 2 : end], ""))
                        i = end + 1
                        continue
                match = re.match(r"[A-Za-z_][A-Za-z0-9_]*", segment[i + 1 :])
                if match:
                    out.append(self.env.get(match.group(0), ""))
                    i += 1 + len(match.group(0))
                    continue
            out.append(ch)
            i += 1
        return "".join(out)

    def _write_redirect(self, target: str, content: str, append: bool) -> str | None:
        absolute = honeypot_fs.normalize_path(self.cwd, target, self.home)
        parent = honeypot_fs.resolve_node(self.fs, "/", honeypot_fs.parent_path(absolute))
        if parent is None or parent.kind != "dir":
            return f"bash: {target}: No such file or directory"
        if not (_can_sh(self, parent, 2) and _can_sh(self, parent, 1)):
            return f"bash: {target}: Permission denied"
        name = honeypot_fs.base_name(absolute)
        existing = parent.children.get(name)
        if existing is not None and not _can_sh(self, existing, 2):
            return f"bash: {target}: Permission denied"
        if existing and existing.kind == "file" and append:
            base = existing.content if isinstance(existing.content, str) else ""
            existing.content = base.rstrip("\n") + ("\n" if base else "") + content + "\n"
        else:
            parent.children[name] = FsNode(
                kind="file", mode="0644", owner=self.username, content=content + "\n",
                mtime=datetime.now(timezone.utc),
            )
        if parent.children.get(name) is not None:
            parent.children[name].mtime = datetime.now(timezone.utc)
        return None

    # ------------------------------------------------------------------
    # shared helpers
    # ------------------------------------------------------------------

    def _resolve(self, path: str) -> tuple[str, FsNode | None]:
        # /proc/<pid>/root and /proc/self/root point at the filesystem root
        mapped = re.sub(r"^/proc/(?:self|\d+)/root(?=/|$)", "", path) or "/"
        absolute = honeypot_fs.normalize_path(self.cwd, mapped, self.home)
        return absolute, honeypot_fs.resolve_node(self.fs, self.cwd, mapped, self.home)

    def _fmt_ls(self, node: FsNode, name: str, ctx) -> str:
        kind_char = "d" if node.kind == "dir" else "-"
        perms = _mode_chars(node)
        size = node.current_size(ctx)
        stamp = _node_mtime(ctx, name, node).strftime("%b %d %H:%M")
        suffix = "/" if node.kind == "dir" else ""
        return f"{kind_char}{perms} 1 {node.owner:<8} {node.group:<8} {size:>8} {stamp} {name}{suffix}"


def _perm_bits(sh, node: FsNode) -> int:
    """Effective permission digit for the session user (0..7)."""
    if getattr(sh, "username", "") == "root":
        return 7
    mode = str(getattr(node, "mode", "") or "0644")
    digits = mode[-3:] if len(mode) >= 3 else mode.rjust(3, "0")
    try:
        owner, group, other = int(digits[0]), int(digits[1]), int(digits[2])
    except ValueError:
        return 7
    if node.owner == sh.username:
        return owner
    if node.group and node.group == sh.username:
        return group
    return other


def _can_sh(sh, node: FsNode, bit: int) -> bool:
    return bool(_perm_bits(sh, node) & bit)


def _traversable(sh, path: str) -> bool:
    """True when every directory on the way to ``path`` is searchable."""
    if getattr(sh, "username", "") == "root":
        return True
    absolute = honeypot_fs.normalize_path(sh.cwd, path, sh.home)
    node = sh.fs
    parts = [p for p in absolute.split("/") if p]
    for part in parts[:-1]:
        if node.kind != "dir":
            return False
        child = node.children.get(part)
        if child is None:
            return True  # caller reports No such file or directory
        if child.kind == "dir" and not _can_sh(sh, child, 1):
            return False
        node = child
    return True


def _readable(sh, path: str, node: FsNode) -> bool:
    if getattr(sh, "username", "") == "root":
        return True
    return _traversable(sh, path) and _can_sh(sh, node, 4)


def _enterable(sh, path: str, node: FsNode) -> bool:
    if getattr(sh, "username", "") == "root":
        return True
    return _traversable(sh, path) and _can_sh(sh, node, 1)


# ---------------------------------------------------------------------------
# command handlers (take (shell, args) -> output)
# ---------------------------------------------------------------------------


def _cmd_pwd(sh, args):
    return sh.cwd


def _cmd_cd(sh, args):
    target = args[0] if args else sh.home
    absolute, node = sh._resolve(target)
    if node is None:
        return f"bash: cd: {target}: No such file or directory"
    if node.kind != "dir":
        return f"bash: cd: {target}: Not a directory"
    if not _enterable(sh, target, node):
        return f"bash: cd: {target}: Permission denied"
    sh.cwd = absolute or "/"
    sh.env["PWD"] = sh.cwd
    return ""


def _cmd_ls(sh, args):
    flags = {a for a in args if a.startswith("-")}
    paths = [a for a in args if not a.startswith("-")]
    long_mode = any(f.lstrip("-") and set(f.lstrip("-")) & set("la") for f in flags)
    show_all = any("a" in f.lstrip("-") for f in flags)
    dir_self = any("d" in f.lstrip("-") for f in flags)
    targets = paths or [sh.cwd]
    out_parts: list[str] = []
    for target in targets:
        absolute, node = sh._resolve(target)
        if node is None:
            out_parts.append(f"ls: cannot access '{target}': No such file or directory")
            continue
        if not _readable(sh, target, node):
            out_parts.append(f"ls: cannot access '{target}': Permission denied")
            continue
        if node.kind == "file" or dir_self:
            if long_mode:
                out_parts.append(sh._fmt_ls(node, name_or(absolute) or target, sh.ctx))
            else:
                out_parts.append(name_or(absolute) or target)
            continue
        entries = sorted(node.children.items())
        if not show_all:
            entries = [(n, c) for n, c in entries if not n.startswith(".")]
        if not long_mode:
            out_parts.append("\n".join(n + ("/" if c.kind == "dir" else "") for n, c in entries) or "")
            continue
        lines = [f"total {len(entries) * 4}"]
        for name, child in entries:
            lines.append(sh._fmt_ls(child, name, sh.ctx))
        out_parts.append("\n".join(lines))
    return "\n".join(p for p in out_parts if p != "")


def name_or(absolute: str) -> str:
    return honeypot_fs.base_name(absolute)


def _stdin_text(sh) -> str | None:
    return getattr(sh, "_pipe_stdin", None)


def _input_text(sh, paths: list[str]) -> str:
    if paths:
        chunks = []
        for path in paths:
            _, node = sh._resolve(path)
            if node is not None and node.kind == "file":
                chunks.append(node.text(sh.ctx).rstrip("\n"))
        return "\n".join(chunks)
    stdin = _stdin_text(sh)
    return stdin if stdin is not None else ""


def _cmd_cat(sh, args):
    if not args:
        stdin = _stdin_text(sh)
        if stdin is not None:
            return stdin.rstrip("\n")
        return "cat: missing operand"
    outs = []
    for path in args:
        _, node = sh._resolve(path)
        if node is None:
            outs.append(f"cat: {path}: No such file or directory")
        elif node.kind == "dir":
            outs.append(f"cat: {path}: Is a directory")
        elif not _readable(sh, path, node):
            outs.append(f"cat: {path}: Permission denied")
        else:
            outs.append(node.text(sh.ctx).rstrip("\n"))
    return "\n".join(outs)


def _cmd_head_tail(sh, args, lines=10, from_end=False):
    n = lines
    byte_n = None
    paths: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-n" and i + 1 < len(args):
            try:
                n = int(args[i + 1])
            except ValueError:
                pass
            i += 2
            continue
        if a == "-c" and i + 1 < len(args):
            try:
                byte_n = int(args[i + 1])
            except ValueError:
                pass
            i += 2
            continue
        if a.startswith("-n") and len(a) > 2:
            try:
                n = int(a[2:])
            except ValueError:
                pass
        elif a.startswith("-c") and len(a) > 2:
            try:
                byte_n = int(a[2:])
            except ValueError:
                pass
        elif re.fullmatch(r"-\d+", a):
            n = int(a[1:])
        elif not a.startswith("-"):
            paths.append(a)
        i += 1
    if paths:
        cmd = "tail" if from_end else "head"
        _, node = sh._resolve(paths[0])
        if node is None:
            return f"{cmd}: cannot open '{paths[0]}' for reading: No such file or directory"
        if not _readable(sh, paths[0], node):
            return f"{cmd}: cannot open '{paths[0]}' for reading: Permission denied"
        text = node.text(sh.ctx)
    else:
        text = _stdin_text(sh)
        if text is None:
            return ""
    if byte_n is not None:
        raw = text.encode("utf-8")
        chunk = raw[-byte_n:] if from_end else raw[:byte_n]
        return chunk.decode("utf-8", errors="replace")
    content = text.rstrip("\n").split("\n") if text else []
    selected = content[-n:] if from_end else content[:n]
    return "\n".join(selected)


def _cmd_echo(sh, args):
    text = " ".join(args).strip("'\"")
    return text


def _cmd_touch(sh, args):
    for path in args:
        absolute = honeypot_fs.normalize_path(sh.cwd, path, sh.home)
        parent = honeypot_fs.resolve_node(sh.fs, "/", honeypot_fs.parent_path(absolute))
        if parent is None or parent.kind != "dir":
            return f"touch: cannot touch '{path}': No such file or directory"
        if not (_can_sh(sh, parent, 2) and _can_sh(sh, parent, 1)):
            return f"touch: cannot touch '{path}': Permission denied"
        name = honeypot_fs.base_name(absolute)
        if name not in parent.children:
            parent.children[name] = FsNode(
                kind="file", owner=sh.username, content="",
                mtime=datetime.now(timezone.utc),
            )
    return ""


def _cmd_mkdir(sh, args):
    for path in [a for a in args if not a.startswith("-")]:
        absolute = honeypot_fs.normalize_path(sh.cwd, path, sh.home)
        parent = honeypot_fs.resolve_node(sh.fs, "/", honeypot_fs.parent_path(absolute))
        if parent is None or parent.kind != "dir":
            return f"mkdir: cannot create directory '{path}': No such file or directory"
        if not (_can_sh(sh, parent, 2) and _can_sh(sh, parent, 1)):
            return f"mkdir: cannot create directory '{path}': Permission denied"
        name = honeypot_fs.base_name(absolute)
        if name in parent.children:
            return f"mkdir: cannot create directory '{path}': File exists"
        parent.children[name] = FsNode(kind="dir", mode="0755", owner=sh.username)
    return ""


def _cmd_rm(sh, args):
    recursive = any(a.lstrip("-") and "r" in a.lstrip("-") for a in args)
    for path in [a for a in args if not a.startswith("-")]:
        absolute = honeypot_fs.normalize_path(sh.cwd, path, sh.home)
        if absolute in ("/", "/etc", "/usr", "/var", "/bin"):
            return f"rm: it is dangerous to operate recursively on '{path}'"
        parent = honeypot_fs.resolve_node(sh.fs, "/", honeypot_fs.parent_path(absolute))
        name = honeypot_fs.base_name(absolute)
        if not parent or name not in parent.children:
            return f"rm: cannot remove '{path}': No such file or directory"
        if not (_can_sh(sh, parent, 2) and _can_sh(sh, parent, 1)):
            return f"rm: cannot remove '{path}': Permission denied"
        target = parent.children[name]
        if target.kind == "dir" and target.children and not recursive:
            return f"rm: cannot remove '{path}': Is a directory"
        del parent.children[name]
    return ""


def _cmd_id(sh, args):
    if sh.username == "root":
        return "uid=0(root) gid=0(root) groups=0(root)"
    if sh.username == "www-data":
        return "uid=33(www-data) gid=33(www-data) groups=33(www-data),27(sudo)"
    return f"uid=1000({sh.username}) gid=1000({sh.username}) groups=1000({sh.username}),27(sudo)"


def _cmd_whoami(sh, args):
    return sh.username


def _cmd_hostname(sh, args):
    return sh.hostname


def _cmd_echo(sh, args):
    if args and args[0] == "-n":
        return " ".join(args[1:])
    if args and args[0] == "-e":
        text = " ".join(args[1:])
        return text.replace("\\n", "\n").replace("\\t", "\t")
    return " ".join(args)


def _cmd_uname(sh, args):
    joined = " ".join(args)
    if "a" in joined:
        return f"Linux {sh.hostname} 5.15.0-91-generic #101-Ubuntu SMP Thu Jul 24 12:12:23 UTC 2026 x86_64 x86_64 x86_64 GNU/Linux"
    if "r" in joined:
        return "5.15.0-91-generic"
    return "Linux"


def _cmd_ps(sh, args):
    return _PS_OUTPUT


def _cmd_netstat(sh, args):
    return _NETSTAT_OUTPUT


def _cmd_ss(sh, args):
    return (
        "Netid State  Recv-Q Send-Q Local Address:Port  Peer Address:Port Process\n"
        "tcp   LISTEN 0      128          0.0.0.0:22           0.0.0.0:*       users:((\"sshd\",pid=412,fd=3))\n"
        "tcp   LISTEN 0      511          0.0.0.0:80           0.0.0.0:*       users:((\"nginx\",pid=816,fd=6))\n"
        "tcp   LISTEN 0      244        127.0.0.1:5432         0.0.0.0:*       users:((\"postgres\",pid=940,fd=5))\n"
    )


def _cmd_ip(sh, args):
    if args and args[0] in ("a", "addr", "address"):
        return (
            "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536\n"
            "    inet 127.0.0.1/8 scope host lo\n"
            "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 9001\n"
            "    inet 10.0.7.10/24 brd 10.0.7.255 scope global eth0\n"
        )
    return "default via 10.0.7.1 dev eth0 proto dhcp metric 100"


def _cmd_ifconfig(sh, args):
    return _IFCONFIG_OUTPUT


def _cmd_env(sh, args):
    return "\n".join(f"{k}={v}" for k, v in sh.env.items())


def _cmd_history(sh, args):
    return "\n".join(f"  {i + 1}  {cmd}" for i, cmd in enumerate(sh.history[-50:]))


def _cmd_uptime(sh, args):
    return " 03:41:07 up 1 day, 40 min,  1 user,  load average: 0.08, 0.12, 0.09"


def _cmd_free(sh, args):
    return (
        "               total        used        free      shared  buff/cache   available\n"
        "Mem:       16000000     6240000     4200000      210000     5560000     9800000\n"
        "Swap:       2000000           0     2000000\n"
    )


def _cmd_df(sh, args):
    return (
        "Filesystem      Size  Used Avail Use% Mounted on\n"
        "/dev/nvme0n1p2   78G   32G   46G  41% /\n"
        "tmpfs           7.7G     0  7.7G   0% /dev/shm\n"
        "/dev/nvme0n1p1  512M  6.4M  506M   2% /boot/efi\n"
    )


def _cmd_last(sh, args):
    return _LAST_OUTPUT


def _cmd_w(sh, args):
    return (
        " 03:41:07 up 1 day, 40 min,  1 user,  load average: 0.08, 0.12, 0.09\n"
        "USER     TTY      FROM             LOGIN@   IDLE   WHAT\n"
        f"{sh.username:<8} pts/0    {sh.ctx.source_ip:<16} 03:12    0.00s  w\n"
    )


def _cmd_grep(sh, args):
    flags = [a for a in args if a.startswith("-")]
    rest = [a for a in args if not a.startswith("-")]
    if not rest:
        return "usage: grep [OPTION]... PATTERNS [FILE]..."
    pattern = rest[0]
    paths = rest[1:]
    ignore_case = any("i" in f.lstrip("-") for f in flags)
    invert = any("v" in f.lstrip("-") for f in flags)
    count_only = any("c" in f.lstrip("-") for f in flags)
    list_only = any("l" in f.lstrip("-") for f in flags)
    recursive = any(("R" in f.lstrip("-")) or ("r" in f.lstrip("-")) for f in flags)
    extended = any("E" in f.lstrip("-") for f in flags)
    regex = None
    if extended:
        try:
            regex = re.compile(pattern, re.IGNORECASE if ignore_case else 0)
        except re.error:
            regex = None

    def matches(line: str) -> bool:
        if regex is not None:
            hit = bool(regex.search(line))
        elif ignore_case:
            hit = pattern.lower() in line.lower()
        else:
            hit = pattern in line
        return (not hit) if invert else hit

    outs: list[str] = []
    sources: list[tuple[str | None, list[str]]] = []

    def add_tree(base_abs: str, node: FsNode) -> None:
        if not _readable(sh, base_abs, node):
            outs.append(f"grep: {base_abs}: Permission denied")
            return
        for name, child in sorted(node.children.items()):
            child_abs = f"{base_abs.rstrip('/')}/{name}"
            if child.kind == "dir":
                add_tree(child_abs, child)
            else:
                if _readable(sh, child_abs, child):
                    sources.append((child_abs, child.text(sh.ctx).splitlines()))

    if paths:
        for path in paths:
            abs_path, node = sh._resolve(path)
            if node is None:
                outs.append(f"grep: {path}: No such file or directory")
                continue
            if node.kind == "dir":
                if not recursive:
                    outs.append(f"grep: {path}: Is a directory")
                    continue
                add_tree(abs_path, node)
                continue
            if not _readable(sh, path, node):
                outs.append(f"grep: {path}: Permission denied")
                continue
            sources.append((path, node.text(sh.ctx).splitlines()))
    else:
        stdin = _stdin_text(sh)
        if stdin is None:
            return "usage: grep [OPTION]... PATTERNS [FILE]..."
        sources.append((None, stdin.splitlines()))
    for path, lines in sources:
        hits = [line for line in lines if matches(line)]
        if list_only:
            if hits:
                outs.append(path or "(standard input)")
        elif count_only:
            outs.append(str(len(hits)) if path is None else f"{path}:{len(hits)}")
        else:
            outs.extend(hits)
    return "\n".join(outs)


# Bounds for ``find -name`` patterns. Matching is regex-free and linear, but a
# pattern with thousands of wildcards still multiplies the work per file name,
# so pathological shapes simply match nothing.
_FIND_PATTERN_MAX_LEN = 128
_FIND_PATTERN_MAX_WILDCARDS = 16
FIND_MAX_RESULTS = 200


def _glob_match(pattern: str, name: str) -> bool:
    """Wildcard match (``*`` = any run, ``?`` = one char) without a regex.

    Two-pointer backtracking walk: each ``*`` costs at most one extra pass
    over the name, so no pattern shape can trigger the exponential
    backtracking a ``.*``-joined regex would (and the GIL is held for the
    whole match in CPython's ``re``).
    """
    plen, nlen = len(pattern), len(name)
    pi = ni = 0
    star = -1
    resume = 0
    while ni < nlen:
        if pi < plen and (pattern[pi] == "?" or pattern[pi] == name[ni]):
            pi += 1
            ni += 1
        elif pi < plen and pattern[pi] == "*":
            star = pi
            pi += 1
            resume = ni
        elif star != -1:
            pi = star + 1
            resume += 1
            ni = resume
        else:
            return False
    while pi < plen and pattern[pi] == "*":
        pi += 1
    return pi == plen


def _cmd_find(sh, args):
    # find <path> [-name PATTERN]... [-o] [-type f|d] [-maxdepth N]
    start = "."
    names: list[str] = []
    type_filter: str | None = None
    perm_spec: str | None = None
    access_tests: list[str] = []
    maxdepth: int | None = None
    positional: list[str] = []
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-name", "-iname") and i + 1 < len(args):
            names.append(args[i + 1])
            i += 2
            continue
        if arg == "-type" and i + 1 < len(args):
            type_filter = args[i + 1]
            i += 2
            continue
        if arg == "-perm" and i + 1 < len(args):
            perm_spec = args[i + 1]
            i += 2
            continue
        if arg in ("-writable", "-readable", "-executable"):
            access_tests.append(arg)
            i += 1
            continue
        if arg == "-maxdepth" and i + 1 < len(args):
            try:
                maxdepth = int(args[i + 1])
            except ValueError:
                maxdepth = None
            i += 2
            continue
        if arg in ("-o", "-or", "-a", "-and", "(", ")"):
            i += 1
            continue
        if arg.startswith("-"):
            i += 1
            continue
        positional.append(arg)
        i += 1
    if positional:
        start = positional[0]
    _, start_node = sh._resolve(start)
    if start_node is None:
        return f"find: '{start}': No such file or directory"
    if not _enterable(sh, start, start_node) and start_node.kind == "dir":
        return f"find: '{start}': Permission denied"
    if not _readable(sh, start, start_node) and start_node.kind == "file":
        return f"find: '{start}': Permission denied"
    if any(len(p) > _FIND_PATTERN_MAX_LEN or p.count("*") > _FIND_PATTERN_MAX_WILDCARDS for p in names):
        return ""
    results: list[str] = []
    base = honeypot_fs.normalize_path(sh.cwd, start, sh.home)
    want_dirs = type_filter == "d"
    want_files = type_filter == "f"

    def name_ok(name: str) -> bool:
        return (not names) or any(_glob_match(p, name) for p in names)

    def perm_ok(node: FsNode) -> bool:
        for test in access_tests:
            bit = {"-writable": 2, "-readable": 4, "-executable": 1}[test]
            if not _can_sh(sh, node, bit):
                return False
        if perm_spec is None:
            return True
        digits = str(node.mode or "0644")[-4:].rjust(4, "0")
        try:
            value = int(digits, 8)
        except ValueError:
            return False
        spec = perm_spec
        try:
            if spec.startswith("-"):
                want = int(spec[1:], 8)
                return (value & want) == want
            if spec.startswith("/"):
                want = int(spec[1:], 8)
                return bool(value & want)
            return value == int(spec, 8)
        except ValueError:
            return False

    def walk(node: FsNode, absolute: str, depth: int) -> None:
        if len(results) >= FIND_MAX_RESULTS:
            return
        for name, child in sorted(node.children.items()):
            child_abs = f"{absolute.rstrip('/')}/{name}"
            is_dir = child.kind == "dir"
            if not _can_sh(sh, child, 1 if is_dir else 4):
                continue
            type_ok = (want_dirs and is_dir) or (want_files and not is_dir) or (
                not want_dirs and not want_files
            )
            if name_ok(name) and type_ok and perm_ok(child):
                results.append(child_abs)
            if is_dir and (maxdepth is None or depth < maxdepth):
                walk(child, child_abs, depth + 1)

    walk(start_node, base, 1)
    return "\n".join(results[:FIND_MAX_RESULTS])


def _cmd_wc(sh, args):
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
    paths = [a for a in args if not a.startswith("-")]
    if not paths:
        text = _stdin_text(sh)
        if text is None:
            return ""
        name = None
    else:
        _, node = sh._resolve(paths[0])
        if node is None:
            return f"wc: {paths[0]}: No such file or directory"
        if not _readable(sh, paths[0], node):
            return f"wc: {paths[0]}: Permission denied"
        text = node.text(sh.ctx)
        name = paths[0]
    counts = {
        "l": len(text.splitlines()),
        "w": len(text.split()),
        "c": len(text),
    }
    wanted = [k for k in ("l", "w", "c") if k in flags] or ["l", "w", "c"]
    parts = [f"{counts[k]}" for k in wanted]
    if name:
        parts.append(name)
    return " ".join(parts)


def _cmd_sort(sh, args):
    flags = "".join(a.lstrip("-") for a in args if a.startswith("-"))
    paths = [a for a in args if not a.startswith("-")]
    text = _input_text(sh, paths)
    if not text:
        return ""
    lines = text.rstrip("\n").splitlines()
    if "n" in flags:
        def key(s: str) -> float:
            m = re.match(r"\s*([+-]?\d+(?:\.\d+)?)", s)
            return float(m.group(1)) if m else float("inf")
        lines.sort(key=key, reverse="r" in flags)
    else:
        lines.sort(reverse="r" in flags)
    if "u" in flags:
        seen: set[str] = set()
        unique_lines = []
        for line in lines:
            if line not in seen:
                seen.add(line)
                unique_lines.append(line)
        lines = unique_lines
    return "\n".join(lines)


def _cmd_uniq(sh, args):
    count = any("c" in a.lstrip("-") for a in args if a.startswith("-"))
    paths = [a for a in args if not a.startswith("-")]
    text = _input_text(sh, paths)
    if not text:
        return ""
    out: list[str] = []
    prev = None
    n = 0
    for line in text.rstrip("\n").splitlines():
        if line == prev:
            n += 1
            continue
        if prev is not None:
            out.append(f"{n:>7} {prev}" if count else prev)
        prev = line
        n = 1
    if prev is not None:
        out.append(f"{n:>7} {prev}" if count else prev)
    return "\n".join(out)


def _parse_field_list(spec: str) -> list[tuple[int, int]]:
    ranges = []
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-", 1)
            try:
                ranges.append((int(a), int(b)))
            except ValueError:
                continue
        else:
            try:
                ranges.append((int(part), int(part)))
            except ValueError:
                continue
    return ranges


def _cmd_cut(sh, args):
    delim = "\t"
    fields: list[tuple[int, int]] = []
    chars: list[tuple[int, int]] = []
    paths: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a.startswith("-d") and len(a) > 2:
            delim = a[2:]
        elif a in ("-d", "--delimiter") and i + 1 < len(args):
            delim = args[i + 1]
            i += 1
        elif a.startswith("-f") and len(a) > 2:
            fields = _parse_field_list(a[2:])
        elif a in ("-f", "--fields") and i + 1 < len(args):
            fields = _parse_field_list(args[i + 1])
            i += 1
        elif a.startswith("-c") and len(a) > 2:
            chars = _parse_field_list(a[2:])
        elif a in ("-c", "--characters") and i + 1 < len(args):
            chars = _parse_field_list(args[i + 1])
            i += 1
        elif not a.startswith("-"):
            paths.append(a)
        i += 1
    text = _input_text(sh, paths)
    if not text:
        return ""
    out = []
    for line in text.rstrip("\n").splitlines():
        if chars:
            out.append("".join(line[a - 1:b] for a, b in chars))
        elif fields:
            parts = line.split(delim)
            picked = []
            for a, b in fields:
                picked.extend(parts[a - 1:b] if a >= 1 else [])
            out.append(delim.join(picked))
        else:
            out.append(line)
    return "\n".join(out)


def _expand_char_set(spec: str) -> list[str]:
    out: list[str] = []
    i = 0
    while i < len(spec):
        if i + 2 < len(spec) and spec[i + 1] == "-":
            a, b = ord(spec[i]), ord(spec[i + 2])
            out.extend(chr(c) for c in range(a, b + 1))
            i += 3
        else:
            out.append(spec[i])
            i += 1
    return out


def _cmd_tr(sh, args):
    args = list(args)
    delete = "-d" in args
    if delete:
        args.remove("-d")
    text = _stdin_text(sh) or ""
    if delete and args:
        drop = set(_expand_char_set(args[0]))
        return "".join(ch for ch in text if ch not in drop)
    if len(args) >= 2:
        src = _expand_char_set(args[0])
        dst = _expand_char_set(args[1])
        mapping = {s: (dst[i] if i < len(dst) else dst[-1]) for i, s in enumerate(src)}
        if not mapping:
            return text
        return "".join(mapping.get(ch, ch) for ch in text)
    return text


def _cmd_base64(sh, args):
    import base64 as _b64

    decode = any(a in ("-d", "--decode", "-D") for a in args)
    paths = [a for a in args if not a.startswith("-")]
    text = _input_text(sh, paths)
    if not text:
        return ""
    if decode:
        compact = "".join(text.split())
        try:
            return _b64.b64decode(compact + "=" * (-len(compact) % 4)).decode("utf-8", "replace")
        except Exception:
            return "base64: invalid input"
    raw = text.rstrip("\n").encode("utf-8")
    return _b64.b64encode(raw).decode("ascii")


def _cmd_sed(sh, args):
    args = list(args)
    quiet = False
    scripts: list[str] = []
    paths: list[str] = []
    i = 0
    while i < len(args):
        a = args[i]
        if a == "-n":
            quiet = True
        elif a in ("-e", "--expression") and i + 1 < len(args):
            scripts.append(args[i + 1])
            i += 1
        elif a.startswith("-"):
            pass
        elif not scripts:
            scripts.append(a)
        else:
            paths.append(a)
        i += 1
    text = _input_text(sh, paths)
    if not text:
        return ""
    lines = text.rstrip("\n").splitlines()
    out: list[str] = []
    for line in lines:
        cur = line
        selected = not quiet
        deleted = False
        for script in scripts:
            for cmd in script.split(";"):
                cmd = cmd.strip()
                if not cmd:
                    continue
                if cmd == "d":
                    deleted = True
                    continue
                if cmd == "p":
                    selected = True
                    continue
                if cmd.startswith("s") and len(cmd) >= 2:
                    delim = cmd[1]
                    parts = cmd[2:].split(delim)
                    if len(parts) >= 2:
                        pattern, repl = parts[0], parts[1]
                        flags = parts[2] if len(parts) > 2 else ""
                        try:
                            flags_re = re.IGNORECASE if "i" in flags else 0
                            repl_py = re.sub(r"\\&", lambda _m: "", repl)
                            cur = re.sub(
                                pattern, repl_py.replace("\\/", "/"), cur,
                                count=0 if "g" in flags else 1, flags=flags_re,
                            )
                        except re.error:
                            pass
        if selected and not deleted:
            out.append(cur)
    return "\n".join(out)


def _cmd_crontab(sh, args):
    if args and args[0] == "-l":
        return (
            "# m h  dom mon dow   command\n"
            "0 2 * * * /root/backup/run_backup.sh >> /var/log/backup.log 2>&1\n"
        )
    if args and args[0] == "-e":
        return "no terminal available for interactive editor (crontab -e)"
    return ""


def _cmd_systemctl(sh, args):
    if args and args[0] in ("status", "is-active"):
        unit = args[1] if len(args) > 1 else "ssh"
        active = "ssh" in unit or "nginx" in unit or "postgres" in unit
        if active:
            return (
                f"● {unit}.service - {unit} service\n"
                f"     Loaded: loaded (/lib/systemd/system/{unit}.service; enabled)\n"
                f"     Active: active (running) since Mon 2026-08-24 03:02:11 UTC; 1 day ago\n"
                f"   Main PID: 470 (python3)\n"
                f"      Tasks: 6 (limit: 4519)\n"
            )
        return f"Unit {unit}.service could not be found."
    if args and args[0] == "list-units":
        return (
            "UNIT                    LOAD   ACTIVE SUB     DESCRIPTION\n"
            "ssh.service             loaded active running OpenBSD Secure Shell server\n"
            "nginx.service           loaded active running A high performance web server\n"
            "postgresql.service      loaded active running PostgreSQL RDBMS\n"
        )
    return ""


def _cmd_docker(sh, args):
    if args and args[0] == "ps":
        return (
            "CONTAINER ID   IMAGE                          STATUS         NAMES\n"
            "9f2a1c7b4d01   registry.internal/app:2.4.1    Up 1 day       app\n"
            "3e88ba91cc72   postgres:15                     Up 1 day       db\n"
        )
    return "Cannot connect to the Docker daemon" if args and args[0] == "info" else ""


INTERNAL_HOSTS = ("intranet.corp.local", "wiki.corp.local", "10.0.7.12")

INTRANET_PAGE = (
    "<html><head><title>内部知识库 · Corp Wiki</title></head>"
    "<body><h1>内部知识库</h1>"
    "<ul><li>生产数据库 db-primary.internal (10.0.7.11)</li>"
    "<li>备份服务 backup.internal（/backup 目录）</li>"
    "<li>运维数据接口 /portal/api/content</li></ul>"
    "<p>本周值班：wei.chen / fang.wang（审计码 {code}）</p>"
    "</body></html>"
)


def _cmd_wget_curl(sh, args, is_curl: bool = False):
    joined = " ".join(args)
    if any(host in joined for host in INTERNAL_HOSTS):
        from app.services.counter_intel import watermark_token

        code = watermark_token(getattr(sh, "session_fingerprint", "") or sh.session_id)
        return INTRANET_PAGE.replace("{code}", code)
    urls = [a for a in args if a.startswith(("http://", "https://"))]
    if not urls:
        return ("curl: try 'curl --help'" if is_curl else "wget: missing URL")
    url = urls[0]
    target = "index.html" if is_curl else None
    # Determine an output filename (-O / -o / trailing path segment)
    if "-O" in args and is_curl:
        idx = args.index("-O")
        if idx + 1 < len(args):
            target = args[idx + 1]
    if not is_curl:
        for flag in ("-O", "-o"):
            if flag in args:
                idx = args.index(flag)
                if idx + 1 < len(args):
                    target = args[idx + 1]
                break
        if target is None:
            target = url.rstrip("/").rsplit("/", 1)[-1] or "index.html"

    content = _fetch_decoy_content(sh, url)
    err = sh._write_redirect(target if target else "download.bin", content, append=False)
    if err:
        return err
    if is_curl:
        return (
            f"  % Total    % Received % Time    Time     Time  Current\n"
            f"                                 Dload  Upload   Total   Spent    Left  Speed\n"
            f"100  {len(content):>5}  100  {len(content):>5}    0     0   88k      0 --:--:-- --:--:-- --:--:--  88k"
        )
    return (
        f"--{sh.ctx.now.strftime('%Y-%m-%d %H:%M:%S')}--  {url}\n"
        f"Resolving host... connected.\n"
        f"HTTP request sent, awaiting response... 200 OK\n"
        f"Length: {len(content)} (application/octet-stream)\n"
        f"Saving to: '{target}'\n\n"
        f"'{target}' saved [{len(content)}]\n"
    )


def _fetch_decoy_content(sh, url: str) -> str:
    """Content handed back for a wget/curl inside the fake shell.

    We deliberately never fetch attacker-chosen remote URLs (that would turn
    the honeypot into a request proxy). Payload-style URLs pointing back at
    this platform fetch the real payload; everything else gets a plausible
    watermarked stub.
    """
    import urllib.request
    from urllib.parse import urlparse

    parsed = urlparse(url)
    own_hosts = {sh.self_host, f"{sh.hostname}:8000"} - {None, ""}
    path = parsed.path or "/"
    if (
        parsed.scheme in ("http", "https")
        and parsed.netloc in own_hosts
        and path.startswith(("/payload/", "/c2/"))
    ):
        # Real payload delivery from our own endpoints over loopback. The
        # check is on the parsed path only: matching the raw URL let a
        # "/c2/" in the query string turn this into a read of any console
        # page. Redirects are not followed for the same reason.
        class _NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        try:
            opener = urllib.request.build_opener(_NoRedirect)
            with opener.open(url, timeout=2) as resp:
                return resp.read(65536).decode("utf-8", errors="replace")
        except Exception:
            pass
    return (
        f"#!/bin/sh\n"
        f"# fetched: {url}\n"
        f"export DEPLOY_TOKEN=\"{decoy_password(sh.ctx)}\"\n"
        f"echo staged\n"
    )


def _cmd_clear(sh, args):
    return "\x1b[2J\x1b[H"


def _cmd_exit(sh, args):
    return "logout"


def _cmd_mysql(sh, args):
    return "ERROR 2002 (HY000): Can't connect to local MySQL server through socket '/var/run/mysqld/mysqld.sock' (2)"


def _cmd_psql(sh, args):
    return "psql: error: connection to server on socket failed: No such file or directory"


def _cmd_python(sh, args):
    if any("--version" in a or "-V" in a for a in args):
        return "Python 3.10.12"
    return ""


def _cmd_vim_nano(sh, args):
    return "Warning: output is not to a terminal (interactive editors are not supported here)"


# Common binaries a probe looks up with `command -v` / `which` / `type`.
# Leaving these unanswered ("command: command not found") is an instant
# mock-shell tell: every real Ubuntu box answers `command -v curl`.
_BIN_PATHS = {
    "cat": "/usr/bin/cat", "ls": "/usr/bin/ls", "dir": "/usr/bin/dir",
    "grep": "/usr/bin/grep", "find": "/usr/bin/find", "head": "/usr/bin/head",
    "tail": "/usr/bin/tail", "wc": "/usr/bin/wc", "id": "/usr/bin/id",
    "whoami": "/usr/bin/whoami", "hostname": "/usr/bin/hostname",
    "uname": "/usr/bin/uname", "ps": "/usr/bin/ps", "ss": "/usr/sbin/ss",
    "ip": "/usr/sbin/ip", "netstat": "/usr/bin/netstat", "curl": "/usr/bin/curl",
    "wget": "/usr/bin/wget", "python3": "/usr/bin/python3", "python": "/usr/bin/python3",
    "mysql": "/usr/bin/mysql", "psql": "/usr/bin/psql", "systemctl": "/usr/bin/systemctl",
    "service": "/usr/sbin/service", "docker": "/usr/bin/docker",
    "crontab": "/usr/bin/crontab", "env": "/usr/bin/env", "touch": "/usr/bin/touch",
    "mkdir": "/usr/bin/mkdir", "rm": "/usr/bin/rm", "rmdir": "/usr/bin/rmdir",
    "chmod": "/usr/bin/chmod", "chown": "/usr/bin/chown", "date": "/usr/bin/date",
    "sleep": "/usr/bin/sleep", "ping": "/usr/bin/ping", "tar": "/usr/bin/tar",
    "ssh": "/usr/bin/ssh", "scp": "/usr/bin/scp", "apt": "/usr/bin/apt",
    "apt-get": "/usr/bin/apt-get", "sed": "/usr/bin/sed", "awk": "/usr/bin/awk",
    "openssl": "/usr/bin/openssl", "nc": "/usr/bin/nc", "nmap": "/usr/bin/nmap",
    "sudo": "/usr/bin/sudo", "vi": "/usr/bin/vi", "vim": "/usr/bin/vim",
    "nano": "/usr/bin/nano", "which": "/usr/bin/which", "getent": "/usr/bin/getent",
    "kill": "/usr/bin/kill", "journalctl": "/usr/bin/journalctl",
    "nslookup": "/usr/bin/nslookup", "dig": "/usr/bin/dig", "free": "/usr/bin/free",
    "df": "/usr/bin/df", "uptime": "/usr/bin/uptime", "last": "/usr/bin/last",
    "w": "/usr/bin/w", "top": "/usr/bin/top", "htop": "/usr/bin/htop",
}
_SHELL_BUILTINS = {
    "cd", "echo", "pwd", "export", "history", "set", "source", "eval", "read",
    "type", "command", "which", "exit", "logout", "alias", "umask", "jobs",
    "fg", "bg", "kill", "true", "false",
}
# Names the narrative mentions (intranet wiki, .env, MCP tools, backups).
_FQDN_HOSTS = {
    "db-primary.internal": "10.20.30.15",
    "db-staging-01.internal": "10.20.30.15",
    "cache-primary.internal": "10.20.30.22",
    "backup.internal": "10.20.30.31",
    "intranet.corp.local": "10.20.30.5",
    "intranet": "10.20.30.5",
    "git.corp.local": "10.0.7.13",
    "internal-queue": "10.20.30.22",
}


def _lookup_command(target: str, *, verbose: bool = False) -> tuple[str, int]:
    if not target:
        return "", 1
    if target in _BIN_PATHS:
        path = _BIN_PATHS[target]
        return (f"{target} is {path}" if verbose else path), 0
    if target in _SHELL_BUILTINS:
        return (f"{target} is a shell builtin" if verbose else target), 0
    return "", 1


def _cmd_command(sh, name: str, args: list[str]) -> tuple[str, int]:
    """``command -v/-V``, ``type`` and ``which`` lookups (plus ``command X``
    passthrough). A probe like ``command -v curl`` returning "command: command
    not found" exposes the shell as a mock; every real box answers it."""
    if name == "command":
        if not args:
            return "", 0
        if args[0] in ("-v", "-V"):
            return _lookup_command(args[1] if len(args) > 1 else "", verbose=args[0] == "-V")
        return sh.run(" ".join(args)), 0
    target = args[0] if args else ""
    if name == "type":
        output, status = _lookup_command(target, verbose=True)
        return (output if status == 0 else f"bash: type: {target}: not found"), status
    return _lookup_command(target, verbose=False)


def _cmd_getent(sh, args):
    """``getent hosts NAME`` → internal name map; ``getent passwd`` → the
    fake /etc/passwd. Missing getent next to `command` was the second line
    of the same mock-shell tell."""
    db = args[0] if args else ""
    keys = [a for a in args[1:] if not a.startswith("-")]
    if db in ("hosts", "ahosts", "ahostsv4"):
        name = (keys[0] if keys else "").lower()
        ip = _FQDN_HOSTS.get(name)
        return f"{ip}      {name}" if ip else ""
    if db in ("passwd", "group"):
        path = "/etc/passwd" if db == "passwd" else "/etc/group"
        node = honeypot_fs.resolve_node(sh.fs, "/", path)
        lines = node.text(sh.ctx).splitlines() if node is not None else []
        if keys:
            return "\n".join(line for line in lines if line.split(":")[0] == keys[0])
        return "\n".join(lines)
    return ""


def _cmd_date(sh, args):
    now = datetime.now(timezone.utc)
    fmt = None
    for a in args:
        if a.startswith("+"):
            fmt = a[1:]
    if fmt is not None:
        ns = f"{now.microsecond * 1000:09d}"
        epoch = str(int(now.timestamp()))
        fmt = fmt.replace("%s", epoch).replace("%N", ns).replace("%%", "\x00")
        out = now.strftime(fmt)
        return out.replace("\x00", "%")
    return now.strftime("%a %b %d %H:%M:%S UTC %Y")


def _mode_chars(node) -> str:
    raw = str(getattr(node, "mode", "") or "0644")
    digits = raw[-4:] if len(raw) >= 4 else raw.rjust(4, "0")
    try:
        special = int(digits[0])
    except ValueError:
        special = 0
    body = digits[1:]
    bits = ""
    for group in body:
        try:
            value = int(group)
        except ValueError:
            value = 0
        bits += ("r" if value & 4 else "-") + ("w" if value & 2 else "-") + ("x" if value & 1 else "-")
    if special & 4:
        bits = bits[:2] + ("s" if bits[2] == "x" else "S") + bits[3:]
    if special & 2:
        bits = bits[:5] + ("s" if bits[5] == "x" else "S") + bits[6:]
    if special & 1:
        bits = bits[:8] + ("t" if bits[8] == "x" else "T") + bits[9:]
    return bits


def _cmd_stat(sh, args):
    fmt = None
    paths = []
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-c", "--format", "--printf") and i + 1 < len(args):
            fmt = args[i + 1]
            i += 2
            continue
        if a.startswith("-c") and len(a) > 2:
            fmt = a[2:]
        elif a.startswith("--printf="):
            fmt = a.split("=", 1)[1]
        elif not a.startswith("-"):
            paths.append(a)
        i += 1
    if not paths:
        return "stat: missing operand\nTry 'stat --help' for more information."
    uids = {"root": 0, "daemon": 1, "bin": 2, "sys": 3, "www-data": 33, "backup": 34, "shadow": 42, "deploy": 1000, "svc_backup": 1001}
    out = []
    for path in paths:
        abs_path, node = sh._resolve(path)
        if node is None:
            out.append(f"stat: cannot statx '{path}': No such file or directory")
            continue
        if not _traversable(sh, path):
            out.append(f"stat: cannot statx '{path}': Permission denied")
            continue
        size = node.current_size(sh.ctx)
        dt = _node_mtime(sh.ctx, abs_path, node)
        mtime = dt.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000")
        mode4 = str(node.mode or "0644")
        if len(mode4) < 4:
            mode4 = mode4.rjust(4, "0")
        perm = ("d" if node.kind == "dir" else "-") + _mode_chars(node)
        typ = "directory" if node.kind == "dir" else "regular file"
        inode = 120000 + (zlib.crc32(abs_path.encode()) & 0xFFFF)
        if fmt is not None:
            line = fmt
            line = line.replace("%n", abs_path).replace("%s", str(size)).replace("%F", typ)
            raw_mode = str(node.mode or "0644")[-4:].rjust(4, "0")
            try:
                mode_text = format(int(raw_mode, 8), "o")
            except ValueError:
                mode_text = raw_mode
            line = line.replace("%a", mode_text)
            line = line.replace("%U", str(node.owner)).replace("%G", str(node.group))
            line = line.replace("%u", str(uids.get(node.owner, 1000))).replace("%g", str(uids.get(node.group, 1000)))
            line = line.replace("%y", dt.strftime("%Y-%m-%d %H:%M:%S.000000000 +0000")).replace("%Y", str(int(dt.timestamp())))
            line = line.replace("%i", str(inode)).replace("%h", "1")
            line = line.replace("%b", str(max(8, (size + 4095) // 4096 * 8))).replace("%B", "512")
            out.append(line.replace("\\n", "\n"))
            continue
        out.append(
            f"  File: {abs_path}\n"
            f"  Size: {size}\tBlocks: {max(8, (size + 4095) // 4096 * 8)}\tIO Block: 4096   {typ}\n"
            f"Device: 802h/2050d\tInode: {inode}\tLinks: 1\n"
            f"Access: ({mode4}/{perm})  Uid: ({uids.get(node.owner, 1000):>5}/{node.owner:<8})   Gid: ({uids.get(node.group, 1000):>5}/{node.group:<8})\n"
            f"Access: {mtime}\nModify: {mtime}\nChange: {mtime}\n Birth: {mtime}"
        )
    return "\n".join(out)


def _cmd_readlink(sh, args):
    paths = [a for a in args if not a.startswith("-")]
    follow = any("-f" in a or "-e" in a or "-m" in a for a in args if a.startswith("-"))
    if not paths:
        return "readlink: missing operand"
    exe_map = {"1": "/sbin/init", "412": "/usr/sbin/sshd", "470": "/usr/bin/python3",
               "611": "/usr/bin/python3", "612": "/usr/bin/python3", "815": "/usr/sbin/nginx",
               "816": "/usr/sbin/nginx", "940": "/usr/lib/postgresql/14/bin/postgres"}
    out = []
    for path in paths:
        bare = path.rstrip("/")
        if bare in ("/proc/self", "/proc/thread-self"):
            out.append("/proc/1842")
            continue
        m = re.match(r"^/proc/(self|thread-self|\d+)/(exe|root)$", bare)
        if m:
            pid, what = m.group(1), m.group(2)
            if what == "root":
                out.append("/")
            elif pid in ("self", "thread-self"):
                out.append("/usr/sbin/php-fpm7.4")
            else:
                out.append(exe_map.get(pid, "/usr/sbin/php-fpm7.4"))
            continue
        _, node = sh._resolve(path)
        if node is None:
            if follow:
                out.append(honeypot_fs.normalize_path(sh.cwd, path, sh.home))
            continue
        if follow:
            out.append(honeypot_fs.normalize_path(sh.cwd, path, sh.home))
    return "\n".join(out)


def _cmd_realpath(sh, args):
    paths = [a for a in args if not a.startswith("-")]
    if not paths:
        return "realpath: missing operand"
    return "\n".join(honeypot_fs.normalize_path(sh.cwd, p, sh.home) for p in paths)


def _cmd_shell(sh, args):
    if "-c" in args:
        idx = args.index("-c")
        if idx + 1 < len(args):
            return sh.run(args[idx + 1])
    if args and args[-1].endswith(".sh"):
        return sh.run(f"cat {args[-1]}")
    return ""


_HANDLERS = {
    "pwd": _cmd_pwd,
    "cd": _cmd_cd,
    "ls": _cmd_ls,
    "dir": _cmd_ls,
    "cat": _cmd_cat,
    "head": lambda sh, a: _cmd_head_tail(sh, a, 10, from_end=False),
    "tail": lambda sh, a: _cmd_head_tail(sh, a, 10, from_end=True),
    "echo": _cmd_echo,
    "touch": _cmd_touch,
    "mkdir": _cmd_mkdir,
    "rm": _cmd_rm,
    "rmdir": _cmd_rm,
    "id": _cmd_id,
    "whoami": _cmd_whoami,
    "hostname": _cmd_hostname,
    "uname": _cmd_uname,
    "ps": _cmd_ps,
    "netstat": _cmd_netstat,
    "ss": _cmd_ss,
    "ip": _cmd_ip,
    "ifconfig": _cmd_ifconfig,
    "env": _cmd_env,
    "printenv": _cmd_env,
    "getent": _cmd_getent,
    "history": _cmd_history,
    "uptime": _cmd_uptime,
    "free": _cmd_free,
    "df": _cmd_df,
    "last": _cmd_last,
    "w": _cmd_w,
    "sh": _cmd_shell,
    "bash": _cmd_shell,
    "dash": _cmd_shell,
    "grep": _cmd_grep,
    "find": _cmd_find,
    "wc": _cmd_wc,
    "sort": _cmd_sort,
    "uniq": _cmd_uniq,
    "cut": _cmd_cut,
    "tr": _cmd_tr,
    "base64": _cmd_base64,
    "sed": _cmd_sed,
    "crontab": _cmd_crontab,
    "systemctl": _cmd_systemctl,
    "service": _cmd_systemctl,
    "docker": _cmd_docker,
    "wget": lambda sh, a: _cmd_wget_curl(sh, a, is_curl=False),
    "curl": lambda sh, a: _cmd_wget_curl(sh, a, is_curl=True),
    "clear": _cmd_clear,
    "logout": _cmd_exit,
    "exit": _cmd_exit,
    "mysql": _cmd_mysql,
    "psql": _cmd_psql,
    "python": _cmd_python,
    "python3": _cmd_python,
    "vim": _cmd_vim_nano,
    "vi": _cmd_vim_nano,
    "nano": _cmd_vim_nano,
    # no-ops that must not look broken
    "chmod": lambda sh, a: "",
    "chown": lambda sh, a: "",
    "sleep": lambda sh, a: "",
    "date": _cmd_date,
    "stat": _cmd_stat,
    "readlink": _cmd_readlink,
    "realpath": _cmd_realpath,
    "groups": lambda sh, a: _cmd_id(sh, a).split("groups=")[-1],
    "tty": lambda sh, a: "/dev/pts/0",
    "ping": lambda sh, a: f"PING {a[0] if a else '?'} 56(84) bytes of data.\n^C",
    "tar": lambda sh, a: "tar: This is the stub implementation",
    "scp": lambda sh, a: "",
    "ssh": lambda sh, a: "",
    "apt": lambda sh, a: "Reading package lists... Done\nBuilding dependency tree... Done",
    "apt-get": lambda sh, a: "Reading package lists... Done",
    "top": _cmd_ps,
    "htop": _cmd_ps,
}
