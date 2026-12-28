"""Bounded, read-only history and live views of Suricata EVE alerts."""

from __future__ import annotations

import json
import math
import os
import stat
import time
from collections import deque
from pathlib import Path
from typing import BinaryIO, Iterator

from meercata import update_sessions
from meercata.pcap_regression import MAX_EVE_LINE_BYTES

MAX_RECENT_ALERTS = 100
MAX_RECENT_SCAN_BYTES = 8 * 1024 * 1024


_SEVERITY = {
    1: ("P1 HIGH", "1;31"),
    2: ("P2 MEDIUM", "33"),
    3: ("P3 LOW", "36"),
    4: ("P4 INFO", "34"),
}


def _field(value: object, limit: int, default: str = "?") -> str:
    if not isinstance(value, str) or not value:
        return default
    # EVE fields can contain packet-derived text. Keep each event on one line.
    text = "".join(ch if ch.isprintable() else "?" for ch in value[:limit])
    return text + ("…" if len(value) > limit else "")


def _matches_alert(event: dict, interface: str, max_priority: int | None) -> bool:
    if event.get("event_type") != "alert" or event.get("in_iface") != interface:
        return False
    alert = event.get("alert")
    if not isinstance(alert, dict):
        return False
    priority = alert.get("severity")
    return max_priority is None or (
        type(priority) is int and 1 <= priority <= max_priority
    )


def format_event(
    event: dict, interface: str, *, color: bool, max_priority: int | None = None,
) -> str | None:
    stamp = _field(event.get("timestamp"), 40)
    if event.get("event_type") == "stats":
        stats = event.get("stats")
        capture = stats.get("capture") if isinstance(stats, dict) else None
        if isinstance(capture, dict):
            packets, drops = capture.get("kernel_packets"), capture.get("kernel_drops")
            if all(type(n) is int and 0 <= n < 2**64 for n in (packets, drops)):
                return f"{stamp}  STATS  packets={packets}  drops={drops}"
        return None
    if not _matches_alert(event, interface, max_priority):
        return None
    alert = event["alert"]
    priority = alert.get("severity")
    label, style = "UNKNOWN", ""
    if type(priority) is int and 0 < priority < 2**32:
        label, style = _SEVERITY.get(priority, (f"P{priority}", ""))
    action = _field(alert.get("action"), 16)
    signature = _field(alert.get("signature"), 240, "(unnamed alert)")
    line = f"{stamp}  ALERT [{label}]  {action}  {signature}"
    return f"\033[{style}m{line}\033[0m" if color and style else line


def _finite_number(value: str) -> float:
    number = float(value)
    if not math.isfinite(number):
        raise ValueError("EVE numbers must be finite")
    return number


def _decode_event(line: bytes | bytearray) -> dict | None:
    try:
        event = json.loads(line, parse_float=_finite_number, parse_constant=_finite_number)
    except (ValueError, RecursionError):
        return None
    return event if isinstance(event, dict) else None


def recent_alerts(
    path: Path, interface: str, *, limit: int = 20, max_priority: int | None = None,
) -> dict:
    """Return the last matching complete events in the current log's bounded tail.

    The end offset is captured once: concurrent appends cannot extend the scan.
    Partial boundary lines, oversized lines, malformed JSON, and non-alert events
    are skipped. Events retain their EVE fields and file order, oldest first.
    """
    if type(limit) is not int or not 1 <= limit <= MAX_RECENT_ALERTS:
        raise ValueError(f"alert limit must be from 1 to {MAX_RECENT_ALERTS}")
    if max_priority is not None and (
        type(max_priority) is not int or not 1 <= max_priority <= 4
    ):
        raise ValueError("maximum alert priority must be from 1 to 4")
    events: deque[dict] = deque(maxlen=limit)
    with _open_eve(path) as source:
        end = os.fstat(source.fileno()).st_size
        start = max(0, end - MAX_RECENT_SCAN_BYTES)
        skipping = False
        if start:
            source.seek(start - 1)
            skipping = source.read(1) != b"\n"
        while source.tell() < end:
            chunk = source.readline(min(MAX_EVE_LINE_BYTES + 1, end - source.tell()))
            if not chunk:
                break
            if skipping or len(chunk) > MAX_EVE_LINE_BYTES:
                skipping = not chunk.endswith(b"\n")
                continue
            if not chunk.endswith(b"\n"):
                continue
            event = _decode_event(chunk)
            if event is not None and _matches_alert(event, interface, max_priority):
                events.append(event)
        scanned_bytes = source.tell() - start
    return {
        "schema_version": 1,
        "interface": interface,
        "events": list(events),
        "count": len(events),
        "limit": limit,
        "max_priority": max_priority,
        "scan_limited": start > 0,
        "scanned_bytes": scanned_bytes,
        "scan_limit_bytes": MAX_RECENT_SCAN_BYTES,
    }


def _open_eve(path: Path) -> BinaryIO:
    # Recheck directory components on every open, including after rotation.
    directory_flags = os.O_PATH | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    directory = os.open("/", directory_flags)
    try:
        for component in path.absolute().parts[1:-1]:
            child = os.open(component, directory_flags, dir_fd=directory)
            os.close(directory)
            directory = child
        flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW | os.O_CLOEXEC
        fd = os.open(path.name, flags, dir_fd=directory)
    finally:
        os.close(directory)
    if not stat.S_ISREG(os.fstat(fd).st_mode):
        os.close(fd)
        raise ValueError("The configured EVE log must be a regular file.")
    return os.fdopen(fd, "rb")


def follow_eve(path: Path) -> Iterator[dict]:
    """Start at EOF, assemble complete bounded JSON lines, and follow rotation."""
    first = True
    while True:
        update_sessions.checkpoint()
        try:
            source = _open_eve(path)
        except FileNotFoundError:
            if first:
                raise
            time.sleep(0.25)
            continue
        with source:
            identity = os.fstat(source.fileno())
            partial = bytearray()
            skipping = False
            if first and source.seek(0, os.SEEK_END):
                source.seek(-1, os.SEEK_CUR)
                skipping = source.read(1) != b"\n"
            first = False
            while True:
                update_sessions.checkpoint()
                chunk = source.readline(65536)
                if chunk:
                    if len(partial) + len(chunk) > MAX_EVE_LINE_BYTES:
                        skipping = True
                        partial.clear()
                    if not skipping:
                        partial.extend(chunk)
                    if chunk.endswith(b"\n"):
                        if not skipping:
                            event = _decode_event(partial)
                            if event is not None:
                                yield event
                        partial.clear()
                        skipping = False
                    continue
                try:
                    current = path.lstat()
                except FileNotFoundError:
                    time.sleep(0.25)
                    continue
                if not os.path.samestat(identity, current):
                    break
                if current.st_size < source.tell():
                    source.seek(0)
                    partial.clear()
                    skipping = False
                time.sleep(0.25)
