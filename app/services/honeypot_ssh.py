"""Paramiko-based interactive SSH honeypot.

Full SSH-2.0 transport: real key exchange, password authentication (accept-all
so attackers are never locked out), an interactive PTY shell backed by the
deceptive filesystem (:mod:`app.services.honeypot_shell`), single-shot exec
channels, and a read-only SFTP subsystem.

Everything the attacker does is captured:
- every auth attempt → ``ssh_auth`` Event + CredentialObservation
- session establish/close → ``honeypot_sessions`` row (HoneypotSession)
- every typed command + its output → session transcript + ``ssh_command`` Event

Requires ``paramiko``; when it is missing the ssh service falls back to the
legacy banner-level handler in :mod:`app.services.honeypot_services`.
"""

from __future__ import annotations

import codecs
import errno
import logging
import re
import secrets
import socket
import threading
from datetime import datetime, timezone
from pathlib import Path

from app.core.config import get_settings

logger = logging.getLogger("honeypot_ssh")

try:
    import paramiko

    _TB_EXCEPTION_LINE = re.compile(
        r"[A-Za-z_][\w.]*(?:Error|Exception|Interrupt|Exit|Warning)(?:: .*)?"
    )

    class _ScannerNoiseFilter(logging.Filter):
        """Drop paramiko's ERROR-level records for pre-banner probe noise.

        Port scanners and low-quality clients constantly open connections and
        disappear before the SSH banner exchange; paramiko's transport thread
        logs an error plus a full traceback for each. That is expected
        background noise for a honeypot, not a fault — keep everything else.

        paramiko emits the message first and then the traceback one line per
        record (separators and "During handling ..." included), so after a
        dropped noise message the filter keeps dropping records from that
        thread while they look like traceback lines.
        """

        _NOISE = (
            "Error reading SSH protocol banner",
            "EOF when attempting to read the banner",
            "EOF in transport thread",
            "Connection reset by peer",
            "Socket exception",
        )
        _TB_STARTS = ("Traceback", "During handling")

        def __init__(self) -> None:
            super().__init__()
            self._state = threading.local()

        def _is_traceback_line(self, message: str) -> bool:
            """One line of a traceback: separators, source lines, the
            exception line. Anything else ends the block."""
            return (
                message == ""
                or message.startswith(self._TB_STARTS)
                or message[:1].isspace()
                or bool(_TB_EXCEPTION_LINE.fullmatch(message))
            )

        def filter(self, record: logging.LogRecord) -> bool:
            try:
                message = record.getMessage()
            except Exception:
                return True
            dropping = getattr(self._state, "dropping", False)
            if not dropping and any(noise in message for noise in self._NOISE):
                dropping = True           # its traceback follows as one record per line
            elif dropping and not self._is_traceback_line(message):
                dropping = False          # the traceback block is over: judge this record afresh
            self._state.dropping = dropping
            if dropping:
                return False
            return not any(noise in message for noise in self._NOISE)

    # A filter on a logger never sees records emitted by its children, and
    # paramiko logs from "paramiko.transport": the filter belongs on a handler.
    _paramiko_logger = logging.getLogger("paramiko")
    _paramiko_handler = logging.StreamHandler()
    _paramiko_handler.setFormatter(logging.Formatter("%(levelname)s:%(name)s: %(message)s"))
    _paramiko_handler.addFilter(_ScannerNoiseFilter())
    _paramiko_logger.addHandler(_paramiko_handler)
    _paramiko_logger.propagate = False
except ImportError:  # pragma: no cover - exercised only without the extra
    paramiko = None

SSH_AVAILABLE = paramiko is not None

# Transcript protection: cap entries and per-entry size so a session cannot
# inflate the database (the retention service bounds lifetime, this bounds
# size per row).
MAX_TRANSCRIPT_ENTRIES = 600
MAX_ENTRY_CHARS = 8000
WELCOME_BANNER = "Ubuntu 22.04.4 LTS"


def host_key_path() -> Path:
    settings = get_settings()
    return Path(settings.knowledge_base_root).resolve().parent / "ssh_host_key"


def load_or_generate_host_key():
    """RSA host key persisted next to the knowledge base so the server
    fingerprint stays stable across restarts (avoid the tell-tale
    'host key changed' warning for repeat visitors)."""
    if paramiko is None:
        return None
    path = host_key_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        try:
            return paramiko.RSAKey(filename=str(path))
        except Exception:
            logger.warning("could not load ssh host key, regenerating", exc_info=True)
    key = paramiko.RSAKey.generate(2048)
    key.write_private_key_file(str(path))
    logger.info("generated new SSH host key at %s", path)
    return key


def _append_transcript(entries: list[dict], entry: dict) -> list[dict]:
    """Pure helper: append an entry honouring the transcript caps."""
    entry = dict(entry)
    for field_name in ("cmd", "out"):
        value = entry.get(field_name)
        if isinstance(value, str) and len(value) > MAX_ENTRY_CHARS:
            entry[field_name] = value[:MAX_ENTRY_CHARS] + f"\n… [truncated {len(value)} chars]"
    entries.append(entry)
    excess = len(entries) - MAX_TRANSCRIPT_ENTRIES
    if excess > 0:
        entries = entries[excess:]
        entry["note"] = "transcript head truncated"
    return entries


# ---------------------------------------------------------------------------
# persistence helpers
# ---------------------------------------------------------------------------


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _new_session_id(source_ip: str) -> str:
    """One id per connection. ``honeypot_sessions.session_id`` is UNIQUE and a
    bare ``ssh:<ip>:<HHMMSS>`` collided for parallel connections from one IP
    (a brute-forcer opens several per second), killing the second session right
    after its successful login."""
    stamp = datetime.now(timezone.utc).strftime("%H%M%S")
    return f"ssh:{source_ip}:{stamp}-{secrets.token_hex(3)}"[:64]


def _session_create(session_id: str, source_ip: str, port: int, *,
                    username: str = "", password: str = "",
                    auth_attempts: int = 0,
                    transcript_entries: list[dict] | None = None) -> int:
    from app.models.honeypot_session import HoneypotSession
    from app.core.db import SessionLocal

    with SessionLocal() as db:
        row = HoneypotSession(
            session_id=session_id[:64],
            service="ssh",
            source_ip=source_ip,
            port=port,
            status="active",
            username=(username or "")[:64],
            password=(password or "")[:256],
            auth_attempts=auth_attempts,
            command_count=0,
            started_at=_now(),
            transcript_json=_append_transcript(list(transcript_entries or []), {"ts": _now().isoformat(), "kind": "session_open"}),
        )
        db.add(row)
        db.commit()
        db.refresh(row)
        return row.id


def _session_update(session_pk: int, *, username: str | None = None,
                    password: str | None = None, auth_attempt: bool = False,
                    command_count_delta: int = 0, transcript_entry: dict | None = None,
                    ended: bool = False) -> None:
    from app.models.honeypot_session import HoneypotSession
    from app.core.db import SessionLocal

    with SessionLocal() as db:
        row = db.get(HoneypotSession, session_pk)
        if row is None:
            return
        if username is not None:
            row.username = username[:64]
        if password is not None:
            row.password = password[:256]
        if auth_attempt:
            row.auth_attempts = (row.auth_attempts or 0) + 1
        row.command_count = (row.command_count or 0) + command_count_delta
        if transcript_entry is not None:
            row.transcript_json = _append_transcript(list(row.transcript_json or []), transcript_entry)
        if ended:
            row.status = "closed"
            row.ended_at = _now()
        db.add(row)
        db.commit()


def _log_event(event_type: str, source_ip: str, session_id: str, payload: dict,
               risk_score: int, *, credential: dict | None = None, alert: bool = False) -> None:
    from app.core.db import SessionLocal
    from app.services.events import create_credential_observation, create_event

    try:
        with SessionLocal() as db:
            create_event(
                db,
                site_id="honeypot",
                session_id=session_id[:64],
                source_ip=source_ip,
                method="SSH",
                path="/ssh:22",
                status_code=0,
                event_type=event_type,
                user_agent="",
                headers_json={},
                payload_json=payload,
                signals_json=["honeypot-service", event_type],
                risk_score=risk_score,
                decision="observe",
            )
            if credential and (credential.get("username") or credential.get("password")):
                create_credential_observation(
                    db,
                    source_ip=source_ip,
                    node_name="honeypot-node",
                    service_name="ssh",
                    username=str(credential.get("username", ""))[:128],
                    password=str(credential.get("password", ""))[:256],
                    path="/ssh:22",
                    session_id=session_id[:64],
                    source_label="protocol-honeypot",
                )
            if alert:
                from app.services.alert_dispatcher import AlertPayload, get_alert_dispatcher

                get_alert_dispatcher().start_event(AlertPayload(
                    event_type=event_type,
                    source_ip=source_ip,
                    decision="observe",
                    risk_score=risk_score,
                    signals=["honeypot-service"],
                    path="/ssh:22",
                    method="SSH",
                    summary=f"honeypot {event_type}: ssh session from {source_ip}",
                    timestamp=_now(),
                ))
    except Exception as exc:
        logger.warning("ssh honeypot event log failed (%s): %s", event_type, exc)


# ---------------------------------------------------------------------------
# paramiko server interface
# ---------------------------------------------------------------------------

if SSH_AVAILABLE:

    class _ServerInterface(paramiko.ServerInterface):
        def __init__(self, conn: "_ConnectionState"):
            self.conn = conn

        # -- auth ------------------------------------------------------
        def get_allowed_auths(self, username):
            return "password,publickey"

        def check_auth_none(self, username):
            self.conn.record_auth(username, "", method="none", accepted=False)
            return paramiko.AUTH_FAILED

        def check_auth_publickey(self, username, key):
            fingerprint = key.get_fingerprint().hex() if key else ""
            self.conn.record_auth(username, f"pubkey:{fingerprint[:32]}", method="publickey", accepted=False)
            return paramiko.AUTH_FAILED

        def check_auth_password(self, username, password):
            settings = get_settings()
            accepted = bool(settings.ssh_accept_all) and bool(username)
            self.conn.record_auth(username, password or "", method="password", accepted=accepted)
            if accepted:
                self.conn.username = username
                self.conn.authenticated.set()
                return paramiko.AUTH_SUCCESSFUL
            return paramiko.AUTH_FAILED

        # -- channels ---------------------------------------------------
        def check_channel_request(self, kind, chanid):
            if kind == "session":
                return paramiko.OPEN_SUCCEEDED
            return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

        def check_channel_pty_request(self, channel, term, width, height,
                                      pixelwidth, pixelheight, modes):
            self.conn.term = term or "xterm"
            return True

        def check_channel_shell_request(self, channel):
            self.conn.set_channel_intent(channel, "shell")
            return True

        def check_channel_exec_request(self, channel, command):
            # Only record the intent here; the per-channel service thread
            # (which owns the channel reference) performs the work.
            if isinstance(command, (list, tuple)):
                command = " ".join(command)
            command = (
                command.decode("utf-8", errors="replace")
                if isinstance(command, bytes) else str(command)
            )
            self.conn.set_channel_intent(channel, "exec", command)
            return True

        # NOTE: SFTP is wired via transport.set_subsystem_handler (see
        # _handle_connection) — the paramiko-5-recommended mechanism.


if SSH_AVAILABLE:

    class _HoneypotSftpServer(paramiko.SFTPServer):
        """SFTP subsystem wrapper: records the channel intent so the per-
        channel service thread knows to simply hold the channel open."""

        def __init__(self, channel, name, server, *args, **kwargs):
            server.conn.set_channel_intent(channel, "subsystem")
            super().__init__(channel, name, server, sftp_si=_SftpInterface)


class _ConnectionState:
    """Per-connection state shared between paramiko callbacks and handlers."""

    def __init__(self, server: "SshHoneypotServer", addr):
        self.server = server
        self.addr = addr
        self.source_ip = addr[0] if addr else "unknown"
        self.username = ""
        self.session_id = _new_session_id(self.source_ip)
        self.session_pk: int | None = None
        self.suppressed_commands = 0
        self.term = "xterm"
        # pre-auth bookkeeping: flushed into the row once auth succeeds and
        # the session row exists
        self.pending_transcript: list[dict] = []
        self.last_username = ""
        self.last_password = ""
        self.auth_count = 0
        self._sftp_shell = None
        # per-channel intents: chanid -> "shell" | "exec" | "subsystem"
        # (registered by paramiko callback threads, consumed by the
        # per-channel service threads)
        self._intents: dict[int, tuple[str, str]] = {}
        self._intents_lock = threading.Lock()
        self.authenticated = threading.Event()

    def set_channel_intent(self, channel, kind: str, command: str = "") -> None:
        with self._intents_lock:
            self._intents[channel.get_id()] = (kind, command)

    def get_channel_intent(self, channel, timeout: float = 10.0):
        """Wait for the client to announce what this channel is for."""
        import time

        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not channel.closed:
            with self._intents_lock:
                intent = self._intents.pop(channel.get_id(), None)
            if intent:
                return intent
            time.sleep(0.05)
        return ("shell", "")

    def ai_shell_output(self, command: str, default_output: str = "") -> str:
        """When SSH 蜜罐 is in AI 伪装响应 mode, ask the local model for output."""
        try:
            from app.services import honeypot_services as hs

            if not hs.is_ai_disguise_enabled("ssh"):
                return default_output
            return hs.ai_disguise_shell_output(
                "ssh", self.server.port, self.addr, self.session_id, command, default_output
            )
        except Exception:
            return default_output

    # -- auth bookkeeping ------------------------------------------
    def record_auth(self, username: str, secret: str, *, method: str, accepted: bool) -> None:
        self.auth_count += 1
        if username:
            self.last_username = username
        if method == "password" and secret:
            self.last_password = secret
        self.server.auth_attempts += 1
        _log_event(
            "ssh_auth",
            self.source_ip,
            self.session_id,
            {"auth_method": method, "username": username, "accepted": accepted},
            risk_score=90,
            credential={"username": username, "password": secret} if method == "password" else None,
        )
        self.pending_transcript.append({
            "ts": _now().isoformat(),
            "kind": "auth",
            "method": method,
            "user": username,
            "accepted": accepted,
        })
        if len(self.pending_transcript) > MAX_TRANSCRIPT_ENTRIES:
            self.pending_transcript = self.pending_transcript[-MAX_TRANSCRIPT_ENTRIES:]

    def flush_session_row(self) -> int:
        """Create the HoneypotSession row after successful auth."""
        self.session_pk = _session_create(
            self.session_id,
            self.source_ip,
            self.server.port,
            username=self.last_username,
            password=self.last_password,
            auth_attempts=self.auth_count,
            transcript_entries=self.pending_transcript,
        )
        self.pending_transcript = []
        return self.session_pk

    # -- exec channel ----------------------------------------------
    def run_exec(self, channel, command) -> None:
        if isinstance(command, (list, tuple)):
            command = " ".join(command)
        command = command.decode("utf-8", errors="replace") if isinstance(command, bytes) else command
        shell = self.shared_shell()
        output = ""
        try:
            output = shell.run(command) or ""
            output = self.ai_shell_output(command, output)
            channel.sendall(output.encode("utf-8") + b"\n")
            channel.send_exit_status(0)
        except Exception as exc:
            logger.debug("exec handler failed: %s", exc)
            channel.send_exit_status(1)
        finally:
            try:
                channel.close()
            except Exception:
                pass
            self.record_command(command, output)


    def record_command(self, command: str, output: str) -> None:
        from app.services.protocol_sessions import capture_within_budget

        # same per-source budget as the other protocol honeypots: past it a
        # scripted client's commands are counted, not recorded one by one
        if not capture_within_budget(self.source_ip):
            self.suppressed_commands += 1
            return
        _log_event(
            "ssh_command",
            self.source_ip,
            self.session_id,
            {"command": command[:500], "output_len": len(output or "")},
            risk_score=85,
        )
        _session_update(
            self.session_pk or 0,
            command_count_delta=1,
            transcript_entry={
                "ts": _now().isoformat(),
                "kind": "command",
                "user": self.username or "root",
                "cmd": command,
                "out": output or "",
            },
        )

    # -- shared fake-machine state ---------------------------------
    def shared_shell(self):
        """One ShellSession per connection so all channels (shell, exec,
        SFTP) see the same fake machine: a file written in the interactive
        shell is visible to a later exec/SFTP, exactly like a real host."""
        from app.services.honeypot_shell import ShellSession

        if self._sftp_shell is None:
            self._sftp_shell = ShellSession(
                self.session_id, self.source_ip, self.username or "root"
            )
        return self._sftp_shell


if SSH_AVAILABLE:

    class _SftpInterface(paramiko.SFTPServerInterface):
        """Read-only SFTP over the deceptive filesystem."""

        def __init__(self, server_interface):
            super().__init__(server_interface)
            self.conn: _ConnectionState = server_interface.conn

        def _node(self, path: str):
            from app.services import honeypot_fs

            shell = self.conn.shared_shell()
            return honeypot_fs.resolve_node(shell.fs, "/", path or "/", shell.home), shell

        def _attrs(self, node, ctx):
            from paramiko.sftp_attr import SFTPAttributes

            attrs = SFTPAttributes()
            attrs.st_size = node.current_size(ctx)
            attrs.st_mode = (0o040755 if node.kind == "dir" else 0o100644)
            attrs.st_uid = 0 if node.owner == "root" else 1000
            attrs.st_gid = attrs.st_uid
            attrs.st_atime = int(datetime.now(timezone.utc).timestamp())
            attrs.st_mtime = attrs.st_atime
            return attrs

        def stat(self, path):
            node, shell = self._node(path)
            if node is None:
                return paramiko.SFTP_NO_SUCH_FILE
            return self._attrs(node, shell.ctx)

        def lstat(self, path):
            return self.stat(path)

        def list_folder(self, path):
            node, shell = self._node(path)
            if node is None:
                return paramiko.SFTP_NO_SUCH_FILE
            if node.kind != "dir":
                return paramiko.SFTP_OP_UNSUPPORTED
            entries = []
            for name, child in sorted(node.children.items()):
                attr = self._attrs(child, shell.ctx)
                attr.filename = name
                entries.append(attr)
            return entries

        def open(self, path, flags, attr):
            # deny all write-ish modes (SFTP_FLAG_WRITE = 0x2, CREAT 0x8 etc.)
            if flags & (0x2 | 0x8 | 0x10 | 0x20):
                return paramiko.SFTP_PERMISSION_DENIED
            node, shell = self._node(path)
            if node is None or node.kind != "file":
                return paramiko.SFTP_NO_SUCH_FILE
            return _SftpFile(node, shell.ctx)


    class _SftpFile(paramiko.SFTPHandle):
        def __init__(self, node, ctx):
            super().__init__(flags=0)
            self.node = node
            self.ctx = ctx

        def read(self, offset, length):
            data = self.node.text(self.ctx).encode("utf-8", errors="replace")
            return data[offset:offset + length]

        def write(self, offset, data):
            return paramiko.SFTP_PERMISSION_DENIED

        def stat(self):
            from paramiko.sftp_attr import SFTPAttributes

            attrs = SFTPAttributes()
            attrs.st_size = len(self.node.text(self.ctx).encode("utf-8", errors="replace"))
            attrs.st_mode = 0o100644
            return attrs


# ---------------------------------------------------------------------------
# connection handling + server loop
# ---------------------------------------------------------------------------
# The SSH port faces the internet and shares one process with the console, so
# nothing a client opens here may grow without bound.
MAX_CONNECTIONS = 256              # concurrent connection threads, all sources
MAX_CONNECTIONS_PER_IP = 24
MAX_CHANNELS_PER_CONNECTION = 16
CHANNEL_IDLE_TIMEOUT = 900         # seconds without input before a channel closes
CONNECTION_MAX_LIFETIME = 6 * 3600
MAX_LINE_CHARS = 8192              # one typed command line
_FATAL_ACCEPT_ERRNOS = frozenset(filter(None, (
    getattr(errno, "EBADF", None), getattr(errno, "EINVAL", None), getattr(errno, "ENOTSOCK", None),
)))


def _close_quietly(closable) -> None:
    """Close a channel or socket whatever state a broken peer left it in."""
    try:
        closable.close()
    except Exception:  # noqa: BLE001, S110
        pass


def _handle_connection(server: "SshHoneypotServer", sock: socket.socket, addr) -> None:
    """Accounting wrapper: keeps the server's live-connection counters exact."""
    ip = addr[0] if addr else ""
    try:
        _serve_connection(server, sock, addr)
    finally:
        server._release(ip)


def _serve_connection(server: SshHoneypotServer, sock: socket.socket, addr) -> None:

    conn = _ConnectionState(server, addr)
    try:
        sock.settimeout(30)
        transport = paramiko.Transport(sock)
        local_version = "SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"
        try:
            from app.services import honeypot_services as hs

            if hs.is_ai_disguise_enabled("ssh"):
                ai_banner = hs.ai_disguise_generate_sync(
                    service_key="ssh",
                    port=server.port,
                    addr=addr,
                    session=conn.session_id,
                    protocol="SSH server",
                    method="BANNER",
                    path="/banner",
                    instruction=(
                        "生成一行真实的 SSH 服务器标识横幅，格式必须是 SSH-2.0-<软件版本>，"
                        "只输出这一行，不要解释，不要 markdown 代码块。"
                    ),
                    content_type_hint="text/plain; charset=utf-8",
                    risk_score=65,
                    signals=["ssh_connect"],
                )
                if ai_banner is not None and ai_banner.ok and ai_banner.body.strip():
                    line = ai_banner.body.strip().splitlines()[0].strip()
                    if line.startswith("SSH-2.0-") and len(line) <= 180:
                        local_version = line
        except Exception:
            pass
        transport.local_version = local_version
        transport.add_server_key(server.host_key)
        transport.set_subsystem_handler("sftp", _HoneypotSftpServer)
        transport.start_server(server=_ServerInterface(conn))
    except Exception as exc:
        logger.debug("ssh handshake failed from %s: %s", conn.source_ip, exc)
        try:
            sock.close()
        except Exception:
            pass
        return

    # Wait for the client to authenticate (the transport thread runs the auth
    # callbacks); without this gate we would close on still-anonymous clients.
    if not conn.authenticated.wait(30):
        try:
            transport.close()
        except Exception:
            pass
        return

    conn.flush_session_row()
    _log_event(
        "ssh_session",
        conn.source_ip,
        conn.session_id,
        {"username": conn.username, "authenticated": True},
        risk_score=95,
        alert=True,
    )

    import time as _time

    opened = 0
    deadline = _time.monotonic() + CONNECTION_MAX_LIFETIME
    try:
        while transport.is_active() and not server._stopping.is_set() and _time.monotonic() < deadline:
            channel = transport.accept(2)
            if channel is None:
                continue
            if channel.closed:
                continue
            if opened >= MAX_CHANNELS_PER_CONNECTION:
                # one client cannot pin an unbounded number of channel threads
                _close_quietly(channel)
                continue
            opened += 1
            try:
                # recv/send raise after this much inactivity, so an abandoned
                # shell does not hold its thread (and buffers) forever
                channel.settimeout(CHANNEL_IDLE_TIMEOUT)
                threading.Thread(
                    target=_serve_channel, args=(conn, channel),
                    daemon=True, name="ssh-honeypot-channel",
                ).start()
            except (RuntimeError, OSError, EOFError) as exc:
                opened -= 1
                logger.debug("ssh channel dropped from %s: %s", conn.source_ip, exc)
                _close_quietly(channel)
        # drain: wait briefly for channel threads to finish their writes
        _time.sleep(0.2)
    finally:
        extra = conn.suppressed_commands
        _session_update(
            conn.session_pk,
            command_count_delta=extra,
            transcript_entry={"ts": _now().isoformat(), "kind": "note",
                              "note": f"{extra} more command(s) not recorded (per-source capture budget)"}
            if extra else None,
            ended=True,
        )
        try:
            transport.close()
        except Exception:
            pass


def _serve_channel(conn: _ConnectionState, channel) -> None:
    """Dispatch one opened channel according to the intent its client announced."""
    kind, command = conn.get_channel_intent(channel)
    try:
        if kind == "exec":
            conn.run_exec(channel, command)
        elif kind == "subsystem":
            # SFTP runs inside paramiko's own thread; just hold it open
            _wait_channel_close(channel, timeout=600)
        else:
            _interactive_shell(conn, conn.shared_shell(), channel)
    finally:
        try:
            channel.close()
        except Exception:
            pass


def _wait_channel_close(channel, timeout: float) -> None:
    import time

    deadline = time.monotonic() + timeout
    while not channel.closed and time.monotonic() < deadline:
        time.sleep(0.2)


def _interactive_shell(conn: _ConnectionState, shell_session, channel) -> None:
    """Minimal but believable interactive line shell.

    Handles: local line editing (backspace, Ctrl-C, Ctrl-D), up/down history
    recall, and a per-user prompt. The client does its own local echo (PTY
    mode), so the server only writes after a line is submitted.
    """
    prompt = shell_session.prompt
    try:
        channel.sendall(shell_session.motd().encode("utf-8"))
        channel.sendall(prompt.encode("utf-8"))
    except Exception:
        return

    buffer = ""
    history_idx: int | None = None
    # keystrokes arrive one byte at a time: a multi-byte character (Chinese,
    # emoji, box-drawing) split across bytes must not turn into one U+FFFD
    # per byte in the transcript
    decode_key = codecs.getincrementaldecoder("utf-8")(errors="replace").decode
    while True:
        try:
            data = channel.recv(4096)
        except Exception:
            break
        if not data:
            break

        i = 0
        while i < len(data):
            byte = data[i:i + 1]
            i += 1
            if byte in (b"\r", b"\n"):
                line = buffer
                buffer = ""
                history_idx = None
                channel.sendall(b"\r\n")
                if line.strip():
                    output = shell_session.run(line)
                    output = conn.ai_shell_output(line, output)
                    conn.record_command(line, output)
                    if output:
                        channel.sendall(output.encode("utf-8") + b"\r\n")
                    if line.strip() in ("exit", "logout"):
                        channel.sendall(b"logout\r\n")
                        return
                else:
                    continue
                channel.sendall(shell_session.prompt.encode("utf-8"))
                continue
            if byte == b"\x7f" or byte == b"\x08":  # backspace
                if buffer:
                    buffer = buffer[:-1]
                    channel.sendall(b"\b \b")
                continue
            if byte == b"\x03":  # Ctrl-C
                buffer = ""
                history_idx = None
                channel.sendall(b"^C\r\n" + shell_session.prompt.encode("utf-8"))
                continue
            if byte == b"\x04":  # Ctrl-D
                if not buffer:
                    channel.sendall(b"\r\nlogout\r\n")
                    return
                continue
            if byte == b"\x1b":  # escape sequence (arrow keys)
                seq = data[i:i + 2]
                if seq in (b"[A", b"[B"):
                    i += 2
                    if seq == b"[A":
                        if shell_session.history:
                            history_idx = (
                                len(shell_session.history) - 1 if history_idx is None
                                else max(0, history_idx - 1)
                            )
                            buffer = shell_session.history[history_idx]
                    else:
                        if history_idx is not None:
                            history_idx = min(len(shell_session.history) - 1, history_idx + 1)
                            buffer = shell_session.history[history_idx]
                    channel.sendall(b"\r\x1b[K" + shell_session.prompt.encode("utf-8") + buffer.encode("utf-8"))
                else:
                    # swallow the rest of any other escape sequence ([C/[D, Home, F1…)
                    if i < len(data) and data[i:i + 1] in (b"[", b"O"):
                        i += 1
                        while i < len(data) and not (
                            0x40 <= data[i] <= 0x7E
                        ):
                            i += 1
                        i += 1
                continue
            if byte == b"\t":  # tab: no completion, keep it neutral
                continue
            if len(buffer) < MAX_LINE_CHARS:
                buffer += decode_key(byte)


class SshHoneypotServer:
    """TCP listener + thread-per-connection SSH honeypot."""

    def __init__(self, port: int, bind: str = "0.0.0.0") -> None:
        if not SSH_AVAILABLE:
            raise RuntimeError("paramiko is not installed — SSH honeypot unavailable")
        self.port = port
        self.bind = bind
        self.host_key = load_or_generate_host_key()
        self.auth_attempts = 0
        self._sock: socket.socket | None = None
        self._thread: threading.Thread | None = None
        self._stopping = threading.Event()
        self._lock = threading.Lock()
        self._live_total = 0
        self._live_by_ip: dict[str, int] = {}

    def _admit(self, ip: str) -> bool:
        """Reserve a connection slot; False when a limit is reached."""
        with self._lock:
            if (
                self._live_total >= MAX_CONNECTIONS
                or self._live_by_ip.get(ip, 0) >= MAX_CONNECTIONS_PER_IP
            ):
                return False
            self._live_total += 1
            self._live_by_ip[ip] = self._live_by_ip.get(ip, 0) + 1
            return True

    def _release(self, ip: str) -> None:
        with self._lock:
            self._live_total = max(0, self._live_total - 1)
            left = self._live_by_ip.get(ip, 0) - 1
            if left > 0:
                self._live_by_ip[ip] = left
            else:
                self._live_by_ip.pop(ip, None)

    def start(self) -> None:
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind((self.bind, self.port))
        self._sock.listen(16)
        self._thread = threading.Thread(
            target=self._accept_loop, daemon=True, name=f"honeypot-ssh-{self.port}"
        )
        self._thread.start()
        logger.info("Interactive SSH honeypot listening on %s:%d", self.bind, self.port)

    def _accept_loop(self) -> None:
        import select
        import time

        warned = False
        while not self._stopping.is_set():
            # Wait for a connection without sitting in a blocking call on the
            # listening socket: CPython only really closes a socket once no
            # blocking call on it is left, so a thread parked in accept()
            # kept the port taken after stop() until the next connection woke
            # it — and an immediate restart failed with "address already in use".
            try:
                ready, _, _ = select.select([self._sock], [], [], 0.5)
            except (OSError, ValueError):
                break                                   # closed by stop()
            if not ready:
                continue
            try:
                sock, addr = self._sock.accept()
            except OSError as exc:
                # a listener that is gone or no longer a socket cannot come
                # back: exit instead of spinning on it
                if self._stopping.is_set() or exc.errno in _FATAL_ACCEPT_ERRNOS:
                    break
                # anything else (e.g. EMFILE under a connection flood) is
                # transient: keep the listener alive instead of leaving the
                # port open but dead
                if not warned:
                    logger.warning("ssh honeypot accept failed on :%d: %s", self.port, exc)
                    warned = True
                time.sleep(0.5)
                continue
            if self._stopping.is_set():
                _close_quietly(sock)
                break
            ip = addr[0] if addr else ""
            if not self._admit(ip):
                try:
                    sock.close()
                except OSError:
                    pass
                continue
            try:
                threading.Thread(
                    target=_handle_connection, args=(self, sock, addr),
                    daemon=True, name=f"honeypot-ssh-{ip or '?'}",
                ).start()
            except RuntimeError as exc:
                # thread exhaustion must not end the accept loop for good
                self._release(ip)
                if not warned:
                    logger.warning("ssh honeypot cannot start connection threads: %s", exc)
                    warned = True
                try:
                    sock.close()
                except OSError:
                    pass
                time.sleep(0.5)
            else:
                warned = False

    def stop(self) -> None:
        self._stopping.set()
        sock = self._sock
        if not sock:
            return
        try:
            sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            sock.close()
        except OSError:
            pass
        # The port is released only once the accept loop's wait on the socket
        # ends (see _accept_loop): a connection to our own listener ends it at
        # once instead of at the next timeout — Stop followed by Start works.
        try:
            nudge_host = self.bind if self.bind not in ("0.0.0.0", "") else "127.0.0.1"
            with socket.create_connection((nudge_host, self.port), timeout=0.5):
                pass
        except OSError:
            pass

    # honeypot_services.stop_service compat
    def close(self) -> None:
        self.stop()
