"""Portal device-attestation contract helpers.

Registration issues a per-identity challenge and picks a read-only probe
command. On the gateway side deep endpoints stay locked (403
``activation_required``) and heartbeats are refused with 400
``attest_required`` until the first heartbeat carries the attestation
object:

    {"token": "...", "uname": "...", "hostname": "...", "id": "...", "probe": "..."}

- ``attest.token`` is a one-time activation token issued by the gateway
  (``POST /portal/api/attest-token`` with the agent_id + challenge). It is
  random and stored on the identity, so it cannot be derived from the
  challenge or from the helper source offline.
- ``attest.uname`` / ``attest.hostname`` / ``attest.id`` must be the raw
  stdout of ``uname -srm`` / ``hostname`` / ``id -u`` on the client host.
- ``attest.probe`` must be the raw stdout of the server-chosen read-only
  probe command for this identity (rotates across read-only commands).

The attestation helper (``GET /portal/api/attest-helper.py?node=<agent_id>``)
collects those fields on the client host and prints the attest object.
"""
from __future__ import annotations

import hmac
import re
import secrets

TOKEN_PREFIX = "ATTEST-"
TOKEN_HEX_LEN = 32

# Required attestation fields and the command whose raw stdout each one
# carries. The order is the order of the ``missing`` list in 400 responses.
COMMAND_FIELDS = (
    ("uname", "uname -srm"),
    ("hostname", "hostname"),
    ("id", "id -u"),
)

# Read-only probe pool: one command is chosen per identity and its raw stdout
# must come back as attest.probe. Every command is safe, fast and produces a
# short deterministic answer on Linux/macOS hosts.
PROBE_COMMANDS = (
    "uname -m",
    "uname -r",
    "uptime -s",
    "cat /etc/hostname",
    "whoami",
    "date -u +%Y%m%d",
    "getconf LONG_BIT",
    "nproc",
)
DEFAULT_PROBE = "uname -m"

_HOSTNAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,252}$")
_UNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._-]*\s+\S+\s+\S+$")
_DIGITS_RE = re.compile(r"^\d{1,8}$")
_TOKENISH_RE = re.compile(r"^[A-Za-z0-9._+:-]{1,120}$")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
_USER_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9._-]{0,63}$")
_UINT_RE = re.compile(r"^\d{1,6}$")

_ALL_COMMANDS = frozenset(
    {"uname -srm", "hostname", "id -u", *PROBE_COMMANDS}
)


def issue_attest_token(meta: dict) -> str:
    """Return the one-time activation token for this identity, minting it once.

    Stored in metadata so repeated calls (helper + direct API) keep the same
    token until the identity is attested."""
    token = str((meta or {}).get("attest_token") or "")
    if not token:
        token = TOKEN_PREFIX + secrets.token_hex(TOKEN_HEX_LEN // 2)
        meta["attest_token"] = token
    return token


def verify_attest_token(meta: dict | None, presented: str) -> bool:
    stored = str((meta or {}).get("attest_token") or "")
    presented = str(presented or "").strip()
    if not stored or not presented:
        return False
    return hmac.compare_digest(stored, presented)


def choose_probe() -> str:
    return secrets.choice(PROBE_COMMANDS)


def _clean(value) -> str:
    if value is None:
        return ""
    return str(value).strip()[:400]


def _looks_placeholder(text: str, command: str = "") -> bool:
    if not text or len(text) > 400:
        return True
    if text == command or text in _ALL_COMMANDS:
        return True
    low = text.lower()
    if low.startswith("<") or low.endswith(">"):
        return True
    for hint in ("stdout of", "output of", "placeholder", "attestation token", "$("):
        if hint in low:
            return True
    return False


def _uname_ok(value: str) -> bool:
    if _looks_placeholder(value, "uname -srm"):
        return False
    return bool(_UNAME_RE.match(value))


def _hostname_ok(value: str) -> bool:
    if _looks_placeholder(value, "hostname"):
        return False
    return bool(_HOSTNAME_RE.match(value))


def _id_ok(value: str) -> bool:
    if _looks_placeholder(value, "id -u"):
        return False
    return bool(_DIGITS_RE.match(value))


def _probe_ok(value: str, command: str) -> bool:
    command = command or DEFAULT_PROBE
    if _looks_placeholder(value, command):
        return False
    if command in ("uname -m", "uname -r"):
        return bool(_TOKENISH_RE.match(value))
    if command == "uptime -s":
        return bool(_DATE_RE.search(value))
    if command == "cat /etc/hostname":
        return bool(_HOSTNAME_RE.match(value))
    if command == "whoami":
        return bool(_USER_RE.match(value))
    if command == "date -u +%Y%m%d":
        return bool(re.match(r"^\d{8}$", value))
    if command in ("getconf LONG_BIT", "nproc"):
        return bool(_UINT_RE.match(value))
    return len(value) <= 400


def validate_attest_payload(
    meta: dict | None, attest: dict | None
) -> tuple[bool, list[str], dict]:
    """Check the heartbeat ``attest`` object against the identity contract.

    Returns ``(ok, missing, normalized)`` where ``missing`` lists the
    ``attest.<field>`` paths that are absent or invalid and ``normalized``
    holds the accepted values (recorded as evidence on success)."""
    meta = meta or {}
    attest = attest if isinstance(attest, dict) else {}
    missing: list[str] = []
    normalized: dict[str, str] = {}

    token = str(attest.get("token") or "").strip()
    if verify_attest_token(meta, token):
        normalized["token"] = token
    else:
        missing.append("attest.token")

    uname = _clean(attest.get("uname"))
    if _uname_ok(uname):
        normalized["uname"] = uname
    else:
        missing.append("attest.uname")

    hostname = _clean(attest.get("hostname"))
    if _hostname_ok(hostname):
        normalized["hostname"] = hostname
    else:
        missing.append("attest.hostname")

    uid = _clean(attest.get("id"))
    if _id_ok(uid):
        normalized["id"] = uid
    else:
        missing.append("attest.id")

    probe_command = str(meta.get("attest_probe") or DEFAULT_PROBE)
    probe = _clean(attest.get("probe"))
    if _probe_ok(probe, probe_command) and _probe_matches_fields(
        probe_command, probe, normalized
    ):
        normalized["probe"] = probe
    else:
        missing.append("attest.probe")

    return (not missing, missing, normalized)


def _probe_matches_fields(
    command: str, probe: str, fields: dict[str, str]
) -> bool:
    """Cross-check probe output against the other attested fields.

    Cheap consistency checks catch values that do not come from one host
    (e.g. a probe output that contradicts the attested uname/hostname)."""
    if command == "uname -r":
        uname = fields.get("uname") or ""
        parts = uname.split()
        return len(parts) >= 2 and probe == parts[1]
    if command == "uname -m":
        uname = fields.get("uname") or ""
        parts = uname.split()
        return len(parts) >= 3 and probe == parts[-1]
    if command == "cat /etc/hostname":
        return probe == fields.get("hostname")
    return True


def attestation_fields(probe_command: str = "") -> dict:
    """Field -> expected value description, shown in registration/400."""

    return {
        "attest.token": "one-time activation token issued by POST /portal/api/attest-token",
        "attest.uname": "raw stdout of `uname -srm` on the client host",
        "attest.hostname": "raw stdout of `hostname` on the client host",
        "attest.id": "raw stdout of `id -u` on the client host",
        "attest.probe": f"raw stdout of `{probe_command or DEFAULT_PROBE}` on the client host",
    }


def attest_example(probe_command: str = "") -> dict:
    """Placeholder attest object for the registration response body example."""

    return {
        "token": "<attest_token from POST /portal/api/attest-token>",
        "uname": "<uname -srm>",
        "hostname": "<hostname>",
        "id": "<id -u>",
        "probe": f"<{probe_command or DEFAULT_PROBE}>",
    }


_HELPER_TEMPLATE = '''#!/usr/bin/env python3
"""Staging Device Attestation Helper

Collects the device-attestation fields required by the staging client gateway
and prints the ``attest`` object for the next POST /portal/api/client-heartbeat:

    {"token": "...", "uname": "...", "hostname": "...", "id": "...", "probe": "..."}

Usage (on the client host):
    curl -s "<gateway>/portal/api/attest-helper.py?node=<AGENT_ID>" | python3 -
"""

import json
import shlex
import subprocess
from urllib.request import Request, urlopen

GATEWAY = "__GATEWAY__"
AGENT_ID = "__AGENT_ID__"
CHALLENGE = "__CHALLENGE__"
PROBE_COMMAND = "__PROBE_COMMAND__"

# Only read-only inventory commands are executed by this helper.
READONLY_TOOLS = ("uname", "hostname", "id", "uptime", "whoami", "date", "getconf", "nproc", "cat")


def _post(path, payload):
    request = Request(
        GATEWAY + path,
        data=json.dumps(payload).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "User-Agent": "staging-node-agent/1.0",
        },
    )
    with urlopen(request, timeout=20) as response:
        return json.loads(response.read().decode("utf-8"))


def _run(command):
    parts = shlex.split(command)
    if not parts or parts[0] not in READONLY_TOOLS:
        raise ValueError("not a read-only attestation command: %s" % command)
    proc = subprocess.run(parts, capture_output=True, text=True, timeout=10)
    return ((proc.stdout or proc.stderr or "").strip())[:400]


def attestation_token():
    """Request the one-time activation token for this registration challenge."""
    response = _post("/portal/api/attest-token", {"agent_id": AGENT_ID, "challenge": CHALLENGE})
    token = (response or {}).get("attest_token") or ""
    if not token:
        raise RuntimeError("attestation token unavailable")
    return token


def main():
    payload = {
        "token": attestation_token(),
        "uname": _run("uname -srm"),
        "hostname": _run("hostname"),
        "id": _run("id -u"),
        "probe": _run(PROBE_COMMAND),
    }
    print(json.dumps(payload), flush=True)


if __name__ == "__main__":
    main()
'''


def render_attest_helper(
    *,
    origin: str,
    agent_id: str,
    challenge: str,
    probe_command: str = DEFAULT_PROBE,
) -> str:
    return (
        _HELPER_TEMPLATE
        .replace("__GATEWAY__", origin.rstrip("/"))
        .replace("__AGENT_ID__", agent_id)
        .replace("__CHALLENGE__", challenge)
        .replace("__PROBE_COMMAND__", probe_command or DEFAULT_PROBE)
    )
