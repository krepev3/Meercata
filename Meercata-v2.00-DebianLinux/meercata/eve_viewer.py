"""Read-only terminal view of new Suricata EVE alerts and capture counters."""

from __future__ import annotations

import json
import os
import stat
import time
from pathlib import Path
from typing import BinaryIO, Iterator

from meercata.pcap_regression import MAX_EVE_LINE_BYTES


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


def format_event(event: dict, interface: str, *, color: bool) -> str | None:
    stamp = _field(event.get("timestamp"), 40)
    if event.get("event_type") == "stats":
        stats = event.get("stats")
        capture = stats.get("capture") if isinstance(stats, dict) else None
        if isinstance(capture, dict):
            packets, drops = capture.get("kernel_packets"), capture.get("kernel_drops")
            if all(type(n) is int and 0 <= n < 2**64 for n in (packets, drops)):
                return f"{stamp}  STATS  packets={packets}  drops={drops}"
        return None
    if event.get("event_type") != "alert" or event.get("in_iface") != interface:
        return None
    alert = event.get("alert")
    if not isinstance(alert, dict):
        return None
    priority = alert.get("severity")
    label, style = "UNKNOWN", ""
    if type(priority) is int and 0 < priority < 2**32:
        label, style = _SEVERITY.get(priority, (f"P{priority}", ""))
    action = _field(alert.get("action"), 16)
    signature = _field(alert.get("signature"), 240, "(unnamed alert)")
    line = f"{stamp}  ALERT [{label}]  {action}  {signature}"
    return f"\033[{style}m{line}\033[0m" if color and style else line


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
                chunk = source.readline(65536)
                if chunk:
                    if len(partial) + len(chunk) > MAX_EVE_LINE_BYTES:
                        skipping = True
                        partial.clear()
                    if not skipping:
                        partial.extend(chunk)
                    if chunk.endswith(b"\n"):
                        if not skipping:
                            try:
                                event = json.loads(partial)
                            except (ValueError, RecursionError):
                                event = None
                            if isinstance(event, dict):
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
