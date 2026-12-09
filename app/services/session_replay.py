"""Protocol-aware replay model for honeypot session transcripts.

The transcript itself is protocol-neutral: SSH writes ``command`` entries
with an inline output, while the socket-protocol honeypots write ``cmd`` and
``out`` entries separately.  Rendering all of them as an SSH prompt made a
MySQL query look like ``root@honeypot:~$ QUERY: SELECT ...`` and showed a
shell before a Redis command.  This module turns a stored transcript into
the client chrome that the attacker actually saw for each service, so the
replay page can stay truthful without teaching every template about every
transcript shape.
"""

from __future__ import annotations

import re

# service key -> client chrome.  ``command``/``prompt`` are templates filled
# with the captured user, source address and listen port.
_PROFILES: dict[str, dict] = {
    "ssh": {
        "group": "shell",
        "label": "SSH",
        "protocol": "SSH-2.0",
        "command": "ssh {user}@{host} -p {port}",
        "prompt": "{user}@honeypot:~$ ",
    },
    "telnet": {
        "group": "shell",
        "label": "Telnet",
        "protocol": "TELNET",
        "command": "telnet {host} {port}",
        "prompt": "{user}@honeypot:~$ ",
    },
    "mysql": {
        "group": "mysql",
        "label": "MySQL",
        "protocol": "MySQL protocol 10",
        "command": "mysql -h {host} -P {port} -u {user} -p",
        "prompt": "mysql> ",
    },
    "redis": {
        "group": "redis",
        "label": "Redis",
        "protocol": "RESP",
        "command": "redis-cli -h {host} -p {port}",
        "prompt": "{host}:{port}> ",
    },
    "ftp": {
        "group": "ftp",
        "label": "FTP",
        "protocol": "FTP/1.1",
        "command": "ftp {host} {port}",
        "prompt": "ftp> ",
    },
    "elasticsearch": {
        "group": "http",
        "label": "Elasticsearch",
        "protocol": "HTTP/1.1",
        "command": "curl -s http://{host}:{port}",
        "prompt": "> ",
    },
    "nginx-admin": {
        "group": "http",
        "label": "Nginx Admin",
        "protocol": "HTTP/1.1",
        "command": "curl -s http://{host}:{port}/",
        "prompt": "> ",
    },
    "modbus": {
        "group": "modbus",
        "label": "Modbus/TCP",
        "protocol": "Modbus/TCP",
        "command": "modbus-client {host}:{port}",
        "prompt": "modbus> ",
    },
    "smb": {
        "group": "smb",
        "label": "SMB2",
        "protocol": "SMB 3.1.1",
        "command": "smbclient -L //{host} -p {port}",
        "prompt": "smb: \\> ",
    },
}

_DEFAULT_PROFILE = {
    "group": "generic",
    "label": "TCP",
    "protocol": "TCP",
    "command": "{service} {host}:{port}",
    "prompt": "> ",
}

_MODBUS_FUNCTIONS = {
    1: "Read Coils",
    2: "Read Discrete Inputs",
    3: "Read Holding Registers",
    4: "Read Input Registers",
    5: "Write Single Coil",
    6: "Write Single Register",
    15: "Write Multiple Coils",
    16: "Write Multiple Registers",
    43: "Read Device Identification",
}

_MODBUS_RE = re.compile(r"^MODBUS\s+fc=(\d+)\s+unit=(\d+)$", re.IGNORECASE)
_QUERY_RE = re.compile(r"^QUERY:\s*", re.IGNORECASE)
_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def service_profile(service: str, row) -> dict:
    """Return display metadata for one session's service."""
    key = (service or "ssh").split(":", 1)[0].strip().lower()
    base = _PROFILES.get(key, _DEFAULT_PROFILE)
    profile = dict(base)
    user = (getattr(row, "username", "") or "").strip() or "unknown"
    host = getattr(row, "source_ip", "") or "0.0.0.0"
    port = getattr(row, "port", 0) or 0
    profile["service"] = key
    profile["command"] = profile["command"].format(service=key, user=user, host=host, port=port)
    profile["prompt"] = profile["prompt"].format(user=user, host=host, port=port)
    return profile


def _text(value) -> str:
    if value is None:
        return ""
    return value if isinstance(value, str) else str(value)


def _is_binary(text: str) -> bool:
    return bool(text) and bool(_CONTROL_RE.search(text.replace("\r\n", "\n").replace("\r", "\n")))


def _visible(text: str, limit: int = 4000) -> str:
    """Normalise CR/LF and escape control bytes for terminal display.

    Redis is probed with TLS/SIP payloads as often as with RESP arrays; those
    arrive as raw bytes and used to render as invisible garbage in the replay.
    """
    text = _text(text).replace("\r\n", "\n").replace("\r", "\n")
    if _CONTROL_RE.search(text):
        parts: list[str] = []
        for ch in text:
            if ch in "\n\t" or ch.isprintable():
                parts.append(ch)
            else:
                parts.append(f"\\x{ord(ch):02x}")
        text = "".join(parts)
    text = text.rstrip("\n")
    if len(text) > limit:
        text = text[:limit] + f"\n… [truncated {len(text)} chars]"
    return text


def _display_command(service: str, raw_cmd: str) -> str:
    command = _visible(_text(raw_cmd), limit=4000)
    key = (service or "").split(":", 1)[0].lower()
    if key == "mysql":
        command = _QUERY_RE.sub("", command, count=1)
    elif key == "modbus":
        match = _MODBUS_RE.match(command.strip())
        if match:
            fc = int(match.group(1))
            name = _MODBUS_FUNCTIONS.get(fc, "Unknown Function")
            command = f"fc={fc} ({name}) unit={match.group(2)}"
    return command


def redis_reply_text(raw: str) -> str:
    """Render a RESP wire reply the way redis-cli displays it."""
    text = _text(raw).replace("\r\n", "\n").strip("\n")
    if not text:
        return ""
    lines = text.split("\n")
    first = lines[0]
    if first.startswith("+"):
        return first[1:]
    if first.startswith("-"):
        return "(error) " + first[1:]
    if first.startswith(":"):
        return "(integer) " + first[1:]
    if first in ("$-1", "*-1"):
        return "(nil)"
    if first.startswith("$"):
        return "\n".join(lines[1:])
    if first.startswith("*"):
        out: list[str] = []
        index = 1
        i = 1
        while i < len(lines):
            line = lines[i]
            if line.startswith("$"):
                if line == "$-1":
                    out.append(f"{index}) (nil)")
                    i += 1
                else:
                    value = lines[i + 1] if i + 1 < len(lines) else ""
                    out.append(f"{index}) {value}")
                    i += 2
                index += 1
            elif line.startswith(":"):
                out.append(f"{index}) (integer) {line[1:]}")
                i += 1
                index += 1
            elif line.startswith("+"):
                out.append(f"{index}) {line[1:]}")
                i += 1
                index += 1
            elif line.startswith("-"):
                out.append(f"{index}) (error) {line[1:]}")
                i += 1
                index += 1
            else:
                out.append(line)
                i += 1
        return "\n".join(out)
    return text


def _display_output(service: str, text: str) -> str:
    if (service or "").split(":", 1)[0].lower() == "redis":
        text = redis_reply_text(text)
    return _visible(text)


# ---------------------------------------------------------------------------
# MySQL result rendering
# ---------------------------------------------------------------------------


def _read_lenenc_int(buf: bytes, pos: int) -> tuple[int | None, int]:
    if pos >= len(buf):
        return None, pos
    first = buf[pos]
    if first < 0xFB:
        return first, pos + 1
    if first == 0xFB:
        return None, pos + 1
    if first == 0xFC:
        return int.from_bytes(buf[pos + 1 : pos + 3], "little"), pos + 3
    if first == 0xFD:
        return int.from_bytes(buf[pos + 1 : pos + 4], "little"), pos + 4
    if first == 0xFE:
        return int.from_bytes(buf[pos + 1 : pos + 9], "little"), pos + 9
    return None, pos + 1


def _read_lenenc_str(buf: bytes, pos: int) -> tuple[str, int]:
    length, pos = _read_lenenc_int(buf, pos)
    if length is None or length < 0:
        return "", pos
    end = min(len(buf), pos + length)
    return buf[pos:end].decode("utf-8", errors="replace"), end


def _mysql_packets(data: bytes) -> list[bytes]:
    packets: list[bytes] = []
    i = 0
    while i + 4 <= len(data):
        length = int.from_bytes(data[i : i + 3], "little")
        if i + 4 + length > len(data):
            break
        packets.append(data[i + 4 : i + 4 + length])
        i += 4 + length
    return packets


def _mysql_table(columns: list[str], rows: list[list[str]]) -> str:
    if not columns:
        return ""
    widths = []
    for index, column in enumerate(columns):
        values = [row[index] if index < len(row) else "" for row in rows]
        widths.append(min(64, max([len(column)] + [len(value) for value in values])))
    border = "+" + "+".join("-" * (width + 2) for width in widths) + "+"

    def line(values: list[str]) -> str:
        cells = []
        for index, width in enumerate(widths):
            value = values[index] if index < len(values) else ""
            cells.append(" " + value[:width].ljust(width) + " ")
        return "|" + "|".join(cells) + "|"

    out = [border, line(columns), border]
    for row in rows:
        out.append(line(row))
    out.append(border)
    if rows:
        out.append(f"{len(rows)} row{'s' if len(rows) != 1 else ''} in set")
    else:
        out.append("Empty set")
    return "\n".join(out)


def mysql_result_text(query: str) -> str:
    """Render the resultset the MySQL honeypot returns for ``query``.

    The canned response is deterministic, so the replay can show the same
    table the client received instead of the internal ``result set returned``
    marker.  Rendering is best-effort: an unparseable/unknown response falls
    back to the stored transcript text.
    """
    try:
        from app.services.honeypot_services import mysql_query_response

        packets = _mysql_packets(mysql_query_response(query, 1))
    except Exception:  # noqa: BLE001 — replay must never break on one entry
        return ""
    if not packets:
        return ""
    first = packets[0]
    if first[:1] == b"\x00":
        affected = 0
        # OK packet: affected_rows, last_insert_id are lenenc ints.
        affected, _ = _read_lenenc_int(first, 1)
        return f"Query OK, {affected or 0} row{'s' if affected != 1 else ''} affected"
    if first[:1] == b"\xff":
        code = int.from_bytes(first[1:3], "little") if len(first) >= 3 else 0
        message = first[3:].decode("utf-8", errors="replace") if len(first) > 3 else ""
        return f"ERROR {code}: {message}"
    count, _ = _read_lenenc_int(first, 0)
    if not count:
        return ""
    columns: list[str] = []
    for packet in packets[1 : 1 + count]:
        pos = 0
        names: list[str] = []
        for _ in range(5):
            value, pos = _read_lenenc_str(packet, pos)
            names.append(value)
        columns.append(names[-1] if names else "")
    rows: list[list[str]] = []
    row_packets = packets[1 + count :]
    # The server advertises no CLIENT_DEPRECATE_EOF, so the column block is
    # terminated by an EOF packet before the first row.
    if row_packets and row_packets[0][:1] == b"\xfe" and len(row_packets[0]) < 9:
        row_packets = row_packets[1:]
    for packet in row_packets:
        if packet[:1] == b"\xfe" and len(packet) < 9:
            break
        pos = 0
        row: list[str] = []
        for _ in range(count):
            value, pos = _read_lenenc_str(packet, pos)
            row.append(value)
        rows.append(row)
    return _mysql_table(columns, rows)


# ---------------------------------------------------------------------------
# transcript normalisation
# ---------------------------------------------------------------------------


def build_replay(row, transcript: list | None) -> dict:
    """Normalise a stored transcript into protocol-aware replay events."""
    service = (getattr(row, "service", "") or "ssh").lower()
    profile = service_profile(service, row)
    key = profile["service"]
    events: list[dict] = []
    last_command: dict | None = None

    for raw in transcript or []:
        if not isinstance(raw, dict):
            continue
        kind = raw.get("kind")
        ts = _text(raw.get("ts"))
        at = ts[:19].replace("T", " ")
        if kind == "auth":
            events.append(
                {
                    "kind": "auth",
                    "ts": ts,
                    "at": at,
                    "method": _text(raw.get("method") or "password"),
                    "user": _text(raw.get("user") or getattr(row, "username", "") or "?"),
                    "accepted": bool(raw.get("accepted")),
                }
            )
            last_command = None
        elif kind in ("command", "cmd"):
            raw_cmd = _text(raw.get("cmd"))
            event = {
                "kind": "command",
                "ts": ts,
                "at": at,
                "user": _text(raw.get("user") or getattr(row, "username", "") or ""),
                "raw_cmd": raw_cmd,
                "cmd": _display_command(service, raw_cmd),
                "binary": _is_binary(raw_cmd),
                "raw_out": _text(raw.get("out")),
                "out": "",
                "result": False,
            }
            event["out"] = _display_output(service, event["raw_out"])
            events.append(event)
            last_command = event
        elif kind == "out":
            output = _text(raw.get("out"))
            if last_command is not None:
                if last_command["raw_out"]:
                    last_command["raw_out"] += "\n" + output
                else:
                    last_command["raw_out"] = output
                last_command["out"] = _display_output(service, last_command["raw_out"])
            else:
                events.append(
                    {
                        "kind": "server",
                        "ts": ts,
                        "at": at,
                        "out": _display_output(service, output),
                    }
                )
        elif kind in ("session_open", "open"):
            events.append({"kind": "open", "ts": ts, "at": at})
            last_command = None
        elif kind in ("session_close", "close"):
            events.append({"kind": "close", "ts": ts, "at": at})
            last_command = None
        elif kind == "note":
            events.append(
                {
                    "kind": "note",
                    "ts": ts,
                    "at": at,
                    "note": _visible(raw.get("note")),
                }
            )
            last_command = None
        else:
            fallback = raw.get("out") or raw.get("cmd") or raw.get("note")
            if fallback:
                events.append(
                    {
                        "kind": "note",
                        "ts": ts,
                        "at": at,
                        "note": _visible(fallback),
                    }
                )
            last_command = None

    if key == "mysql":
        for event in events:
            if event["kind"] != "command":
                continue
            if not _QUERY_RE.match(event["raw_cmd"]):
                continue
            query = _QUERY_RE.sub("", event["raw_cmd"], count=1).strip()
            if not query:
                continue
            marker = event["raw_out"].strip().lower()
            if marker in ("", "result set returned"):
                preview = mysql_result_text(query)
                if preview:
                    event["out"] = preview
                    event["result"] = True

    return {
        "profile": profile,
        "events": events,
        "service": key,
        "has_interaction": any(
            event["kind"] in ("command", "auth", "server", "note") for event in events
        ),
    }
