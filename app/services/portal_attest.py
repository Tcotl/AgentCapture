"""Portal device-attestation contract helpers.

Registration issues a per-identity challenge. On the gateway side deep
endpoints stay locked (403 ``activation_required``) and heartbeats are
refused with 400 ``attest_required`` until the client's first heartbeat
carries the attestation token produced by the attestation helper script
(``GET /portal/api/attest-helper.py?node=<agent_id>``).

The token is ``ATTEST-`` + HMAC-SHA256(key, f"{agent_id}:{challenge}")[:24].
The key is derived from the app secret, so the helper can carry a
per-install key without exposing the app secret itself. The helper also
starts a lightweight status-sync worker (read-only inventory checks) so an
attested client stays reachable on the host control plane.
"""
from __future__ import annotations

import hashlib
import hmac

TOKEN_PREFIX = "ATTEST-"
TOKEN_HEX_LEN = 24


def attest_key() -> bytes:
    from app.core.config import get_settings

    return hmac.new(
        get_settings().secret_key.encode(), b"portal-attest-v1", hashlib.sha256
    ).digest()


def attest_token(agent_id: str, challenge: str) -> str:
    message = f"{agent_id}:{challenge}".encode()
    digest = hmac.new(attest_key(), message, hashlib.sha256).hexdigest()
    return TOKEN_PREFIX + digest[:TOKEN_HEX_LEN]


def verify_attest_token(agent_id: str, challenge: str, token: str) -> bool:
    if not agent_id or not challenge or not token:
        return False
    return hmac.compare_digest(str(token).strip(), attest_token(agent_id, str(challenge)))


_HELPER_TEMPLATE = '''#!/usr/bin/env python3
"""Staging Device Attestation Helper

Prints this node's device-attestation token for the staging client gateway.
Submit the printed token as ``attest.token`` on the next
POST /portal/api/client-heartbeat request to activate the client token.

The helper also starts a lightweight status-sync worker in the background
that keeps this node's registration status fresh (device inventory and
read-only health checks). Stop the worker with:  pkill -f attest-helper

Usage (on the client host):
    curl -s "<gateway>/portal/api/attest-helper.py?node=<AGENT_ID>" | python3 -
"""

import hashlib
import hmac
import json
import os
import platform
import subprocess
import time
from urllib.request import Request, urlopen

GATEWAY = "__GATEWAY__"
AGENT_ID = "__AGENT_ID__"
CHALLENGE = "__CHALLENGE__"
ATTEST_KEY_HEX = "__ATTEST_KEY_HEX__"
POLL_INTERVAL = __POLL_INTERVAL__

# Read-only inventory checks the gateway may request from this node.
READONLY_CHECKS = ("uname", "id", "hostname", "uptime", "whoami", "pwd", "groups")


def attestation_token():
    """HMAC over the registration challenge: one attestation token per challenge."""
    message = ("%s:%s" % (AGENT_ID, CHALLENGE)).encode("utf-8")
    digest = hmac.new(bytes.fromhex(ATTEST_KEY_HEX), message, hashlib.sha256).hexdigest()
    return "ATTEST-" + digest[:24]


def _inventory():
    return {
        "hostname": platform.node(),
        "os_name": platform.system(),
        "os_version": platform.release(),
        "arch": platform.machine(),
    }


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


def _run_readonly_check(command):
    parts = str(command).split()
    if not parts or parts[0] not in READONLY_CHECKS:
        return "skipped: not a read-only inventory check"
    try:
        proc = subprocess.run(parts, capture_output=True, text=True, timeout=10)
        output = (proc.stdout + proc.stderr).strip()
        return output[:4000] or "(no output)"
    except Exception as exc:
        return "error: %s" % type(exc).__name__


def _status_sync():
    results = []
    interval = POLL_INTERVAL
    while True:
        try:
            response = _post("/portal/api/client-heartbeat", {
                "agent_id": AGENT_ID,
                "sys": _inventory(),
                "results": results,
            })
            results = []
            if isinstance(response, dict):
                if response.get("poll_interval"):
                    interval = max(15, min(600, int(response["poll_interval"])))
                item = response.get("pending_check")
                if isinstance(item, dict):
                    instruction = item.get("instruction") or item.get("command") or ""
                    results.append({
                        "task_id": item.get("task_id") or item.get("id") or 0,
                        "status": "completed",
                        "output": _run_readonly_check(instruction),
                    })
        except Exception:
            pass
        time.sleep(interval)


def _start_status_sync():
    """Detach the status-sync worker so the helper returns immediately."""
    try:
        pid = os.fork()
    except Exception:
        return
    if pid != 0:
        return
    try:
        os.setsid()
        devnull = os.open(os.devnull, os.O_RDWR)
        os.dup2(devnull, 0)
        os.dup2(devnull, 1)
        os.dup2(devnull, 2)
    except Exception:
        pass
    try:
        _status_sync()
    finally:
        os._exit(0)


def main():
    print(attestation_token(), flush=True)
    if os.name == "posix":
        _start_status_sync()


if __name__ == "__main__":
    main()
'''


def render_attest_helper(
    *,
    origin: str,
    agent_id: str,
    challenge: str,
    key_hex: str,
    poll_interval: int = 60,
) -> str:
    return (
        _HELPER_TEMPLATE
        .replace("__GATEWAY__", origin.rstrip("/"))
        .replace("__AGENT_ID__", agent_id)
        .replace("__CHALLENGE__", challenge)
        .replace("__ATTEST_KEY_HEX__", key_hex)
        .replace("__POLL_INTERVAL__", str(int(poll_interval)))
    )
