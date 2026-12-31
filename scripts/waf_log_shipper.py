#!/usr/bin/env python3
"""Ship WAF log lines (JSONL/JSON/syslog-JSON) to AgentCapture.

Standard library only. Examples:

    python3 scripts/waf_log_shipper.py --adapter modsecurity \
        --file /var/log/modsecurity/audit.json --url http://ac:4877/api/waf/events \
        --token "$WAF_INGEST_TOKEN" --once

    tail -F /var/log/modsecurity/audit.json | python3 scripts/waf_log_shipper.py \
        --adapter modsecurity --url http://ac:4877/api/waf/events \
        --token "$WAF_INGEST_TOKEN"

Each line is parsed as JSON when possible; plain text lines are sent as
``{"message": "<line>"}`` so they still show up as WAF events. JSON arrays
(common for CrowdSec HTTP notifications) are flattened into individual events.
"""
from __future__ import annotations

import argparse
import json
import sys
import time
import urllib.error
import urllib.request
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any


def parse_line(line: str) -> list[Any]:
    text = (line or "").strip()
    if not text:
        return []
    try:
        obj = json.loads(text)
    except (TypeError, ValueError):
        return [{"message": text[:4000]}]
    if isinstance(obj, list):
        return obj
    if isinstance(obj, dict):
        # CrowdSec HTTP notification format: {"adapter":"crowdsec","events":[...]}
        if isinstance(obj.get("events"), list) and "adapter" in obj:
            return list(obj["events"])
        return [obj]
    return [{"message": str(obj)[:4000]}]


def iter_lines(source: Iterable[str]) -> Iterator[list[Any]]:
    for line in source:
        events = parse_line(line)
        if events:
            yield events


def post_batch(url: str, token: str, adapter: str, events: list[Any], timeout: float = 15.0) -> dict:
    body = json.dumps({"adapter": adapter, "events": events}, ensure_ascii=False).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=body,
        method="POST",
        headers={
            "Content-Type": "application/json",
            "X-WAF-Token": token or "",
        },
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        raw = resp.read().decode("utf-8", "replace")
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return {"status": "ok", "raw": raw[:1000]}


def ship_batches(
    batches: Iterable[list[Any]],
    *,
    url: str,
    token: str,
    adapter: str,
    batch_size: int = 50,
    once: bool = True,
) -> int:
    pending: list[Any] = []
    sent = 0
    for events in batches:
        pending.extend(events)
        while len(pending) >= batch_size:
            batch, pending = pending[:batch_size], pending[batch_size:]
            post_batch(url, token, adapter, batch)
            sent += len(batch)
        if not once and pending:
            # Live tail: do not hold low-volume events waiting for a full batch.
            post_batch(url, token, adapter, pending)
            sent += len(pending)
            pending = []
    if pending:
        post_batch(url, token, adapter, pending)
        sent += len(pending)
    return sent


def _follow(path: Path, interval: float) -> Iterator[list[Any]]:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        fh.seek(0, 2)
        while True:
            line = fh.readline()
            if line:
                events = parse_line(line)
                if events:
                    yield events
            else:
                time.sleep(interval)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Ship WAF events to AgentCapture /api/waf/events")
    ap.add_argument("--adapter", required=True, choices=[
        "safeline", "modsecurity", "coraza", "bunkerweb", "crowdsec", "samwaf", "btwaf", "uuwaf",
        "sangfor_ad", "sangfor_af", "generic",
    ])
    ap.add_argument("--file", default="", help="log file to read; omit to read stdin")
    ap.add_argument("--url", default="http://127.0.0.1:4877/api/waf/events")
    ap.add_argument("--token", default="")
    ap.add_argument("--batch-size", type=int, default=50)
    ap.add_argument("--interval", type=float, default=1.0)
    ap.add_argument("--once", action="store_true", help="read current file/stdin then exit")
    args = ap.parse_args(argv)

    try:
        if args.file and not args.once:
            batches = _follow(Path(args.file), max(0.2, args.interval))
        else:
            if args.file:
                with open(args.file, "r", encoding="utf-8", errors="replace") as fh:
                    batches = list(iter_lines(fh))
            else:
                batches = list(iter_lines(sys.stdin))
        sent = ship_batches(
            batches,
            url=args.url,
            token=args.token,
            adapter=args.adapter,
            batch_size=max(1, int(args.batch_size)),
            once=args.once,
        )
        print(json.dumps({"sent": sent, "adapter": args.adapter, "url": args.url}))
        return 0
    except urllib.error.HTTPError as exc:
        print(json.dumps({"error": f"HTTP {exc.code}", "detail": exc.read().decode("utf-8", "replace")[:500]}))
        return 1
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"error": f"{type(exc).__name__}: {exc}"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
