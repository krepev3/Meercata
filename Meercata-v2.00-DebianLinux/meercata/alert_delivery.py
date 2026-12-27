"""Bounded EVE alert forwarding with a durable cursor and enqueue intent."""

from __future__ import annotations

import hashlib
import ipaddress
import json
import os
import re
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, BinaryIO, Callable

from meercata.errors import MeercataError, MonitorDeliveryError
from meercata.eve_viewer import _decode_event, _field, _matches_alert, _open_eve
from meercata.health_config import _read_config, load_health_config
from meercata.locking import ControllerLock
from meercata.monitor_delivery import (
    DeliveryOutbox, _atomic_json_write, _read_regular, _utc,
)
from meercata.paths import MeercataPaths
from meercata.pcap_regression import MAX_EVE_LINE_BYTES

MAX_SCAN_BYTES = 8 * 1024 * 1024
MAX_SCAN_LINES = 1_000
_HASH = re.compile(r"[0-9a-f]{64}\Z")


class AlertForwarder:
    def __init__(
        self, paths: MeercataPaths, *, outbox: DeliveryOutbox | None = None,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.paths = paths
        self.outbox = outbox or DeliveryOutbox(paths, channel="alerts", delivery_budget_seconds=20)
        self.wall_clock = wall_clock
        self.state_file = paths.state_dir / "alerts" / "checkpoint.json"
        self.lock_file = paths.run_dir / "alerts" / "collect.lock"

    def collect(self) -> dict[str, Any]:
        """First invocation starts at EOF; later invocations resume durably."""
        config = load_health_config(self.paths)
        if config.mode != "ids":
            raise MonitorDeliveryError("alert forwarding currently requires IDS mode")
        raw = _read_config(self.paths.controller_config_file)
        settings = raw.get("alert_forwarding", {})
        if not isinstance(settings, dict) or set(settings) - {"max_priority"}:
            raise MonitorDeliveryError("alert_forwarding accepts only max_priority")
        priority = settings.get("max_priority", 2)
        if type(priority) is not int or not 1 <= priority <= 4:
            raise MonitorDeliveryError("alert_forwarding.max_priority must be from 1 to 4")
        lock = ControllerLock(self.lock_file)
        lock.acquire("alert-collect")
        with lock:
            state = self._read_state()
            if state is None:
                with _open_eve(config.eve_path) as source:
                    source.seek(0, os.SEEK_END)
                    # A pre-existing partial line belongs to history too.
                    end = source.tell()
                    source.seek(max(0, end - 1))
                    discarding = end > 0 and source.read(1) != b"\n"
                    state = {
                        "schema_version": 1, "forwarder_id": str(uuid.uuid4()),
                        "interface": config.interface, "eve_path": str(config.eve_path),
                        "sequence": 0, "cursor": _cursor(source, end, discarding),
                        "pending": None, "last_run_utc": _utc(int(self.wall_clock())),
                        "gap_count": 0,
                    }
                self._save(state)
                return self._report(state, "initialized-at-eof", 0, 0, 0)
            if state["interface"] != config.interface or state["eve_path"] != str(config.eve_path):
                raise MonitorDeliveryError("alert source configuration changed; explicit resync is required")
            self._complete_pending(state)
            scanned = lines = queued = 0
            while scanned < MAX_SCAN_BYTES and lines < MAX_SCAN_LINES:
                source, next_cursor = _resume(config.eve_path, state["cursor"])
                rotated = next_cursor is not None
                with source:
                    while scanned < MAX_SCAN_BYTES and lines < MAX_SCAN_LINES:
                        start = source.tell()
                        chunk = source.readline(min(MAX_EVE_LINE_BYTES + 1, MAX_SCAN_BYTES - scanned))
                        scanned += len(chunk)
                        if not chunk:
                            break
                        complete = chunk.endswith(b"\n")
                        discarding = state["cursor"]["discarding"]
                        if not complete and not discarding and len(chunk) <= MAX_EVE_LINE_BYTES:
                            # The byte budget can split a complete record in either file.
                            # Leave the cursor at its start for a fresh budget on the next pass.
                            if rotated and source.tell() == os.fstat(source.fileno()).st_size:
                                raise MonitorDeliveryError("rotated EVE ends with an incomplete line; explicit resync is required")
                            state["last_run_utc"] = _utc(int(self.wall_clock()))
                            self._save(state)
                            return self._report(state, "collected", scanned, lines, queued)
                        after = _cursor(source, source.tell(), not complete)
                        lines += int(complete)
                        event = None
                        if complete and not discarding and len(chunk) <= MAX_EVE_LINE_BYTES:
                            value = _decode_event(chunk)
                            if value is not None and _matches_alert(value, config.interface, priority):
                                event = _notification(value, state, start, chunk, int(self.wall_clock()))
                        if event is not None:
                            # Persist intent BEFORE enqueue. Recovery reuses the same event ID,
                            # including if delivery completed before this cursor was committed.
                            state["pending"] = {"event": event, "after": after}
                            self._save(state)
                            self._complete_pending(state)
                            queued += 1
                        else:
                            state["cursor"] = after
                    if not rotated or source.tell() < os.fstat(source.fileno()).st_size:
                        break
                # Old inode drained. Pin the current file at zero; never jump past
                # its records, even if this run exhausted its processing budget.
                with _open_eve(config.eve_path) as current:
                    current_cursor = _cursor(current, 0)
                    if current_cursor != next_cursor:
                        raise MonitorDeliveryError("EVE rotated again before it could be drained; explicit resync is required")
                    state["cursor"] = current_cursor
                self._save(state)
            state["last_run_utc"] = _utc(int(self.wall_clock()))
            self._save(state)
            return self._report(state, "collected", scanned, lines, queued)

    def run(self) -> dict[str, Any]:
        # A source gap must not prevent already queued events from being sent.
        try:
            collection = self.collect()
        except (MeercataError, OSError, ValueError) as exc:
            collection = {"status": "source-error", "error": str(exc), "exit_code": 3}
        delivery = self.outbox.deliver()
        health = self.outbox.health()
        return {
            "schema_version": 1, "status": "alert-delivery-run",
            "collection": collection, "delivery": delivery, "health": health,
            "exit_code": max(int(collection.get("exit_code", 0)), health["exit_code"]),
        }

    def status(self) -> dict[str, Any]:
        state = self._read_state()
        return {
            "schema_version": 1, "status": "uninitialized" if state is None else "alert-forwarding-status",
            "checkpoint": state, "delivery": self.outbox.status(),
        }

    def resync(self) -> dict[str, Any]:
        """Explicitly acknowledge a source gap and resume at the current EOF."""
        config = load_health_config(self.paths)
        lock = ControllerLock(self.lock_file)
        lock.acquire("alert-resync")
        with lock:
            state = self._read_state()
            if state is None:
                raise MonitorDeliveryError("initialize alert forwarding before resync")
            self._complete_pending(state)
            with _open_eve(config.eve_path) as source:
                source.seek(0, os.SEEK_END)
                end = source.tell()
                source.seek(max(0, end - 1))
                discarding = end > 0 and source.read(1) != b"\n"
                state.update({
                    "interface": config.interface, "eve_path": str(config.eve_path),
                    "cursor": _cursor(source, end, discarding),
                    "last_run_utc": _utc(int(self.wall_clock())),
                    "gap_count": state["gap_count"] + 1,
                })
            self._save(state)
            return self._report(state, "gap-acknowledged-at-eof", 0, 0, 0)

    def _complete_pending(self, state: dict[str, Any]) -> None:
        pending = state["pending"]
        if pending is not None:
            self.outbox.ensure(pending["event"])
            state.update({"cursor": pending["after"], "sequence": pending["event"]["sequence"], "pending": None})
            self._save(state)

    def _read_state(self) -> dict[str, Any] | None:
        if not self.state_file.exists() and not self.state_file.is_symlink():
            return None
        raw = _read_regular(self.state_file, 64 * 1024, "alert checkpoint")
        try:
            state = json.loads(raw)
            if not isinstance(state, dict) or set(state) != {
                "schema_version", "forwarder_id", "interface", "eve_path", "sequence",
                "cursor", "pending", "last_run_utc", "gap_count",
            }:
                raise ValueError()
            if state["schema_version"] != 1 or str(uuid.UUID(state["forwarder_id"])) != state["forwarder_id"]:
                raise ValueError()
            if any(type(state[key]) is not int or state[key] < 0 for key in ("sequence", "gap_count")):
                raise ValueError()
            if not isinstance(state["interface"], str) or not isinstance(state["eve_path"], str):
                raise ValueError()
            if not isinstance(state["last_run_utc"], str):
                raise ValueError()
            _validate_cursor(state["cursor"])
            if state["pending"] is not None:
                pending = state["pending"]
                if not isinstance(pending, dict) or set(pending) != {"event", "after"}:
                    raise ValueError()
                event = validate_alert_event(pending["event"])
                if event["sequence"] != state["sequence"] + 1 or event["source"]["forwarder_id"] != state["forwarder_id"]:
                    raise ValueError()
                _validate_cursor(pending["after"])
            return state
        except (ValueError, TypeError, KeyError, AttributeError) as exc:
            raise MonitorDeliveryError("alert checkpoint is invalid") from exc

    def _save(self, state: dict[str, Any]) -> None:
        _atomic_json_write(self.state_file, state)

    @staticmethod
    def _report(state: dict[str, Any], status: str, scanned: int, lines: int, queued: int) -> dict[str, Any]:
        return {
            "schema_version": 1, "status": status, "scanned_bytes": scanned,
            "complete_lines": lines, "queued": queued, "sequence": state["sequence"],
            "gap_count": state["gap_count"], "exit_code": 0,
        }


def _anchor(source: BinaryIO, offset: int) -> str:
    position = source.tell()
    source.seek(max(0, offset - 128))
    data = source.read(min(offset, 128))
    source.seek(position)
    return hashlib.sha256(data).hexdigest()


def _cursor(source: BinaryIO, offset: int, discarding: bool = False) -> dict[str, Any]:
    metadata = os.fstat(source.fileno())
    return {
        "device": metadata.st_dev, "inode": metadata.st_ino, "offset": offset,
        "anchor": _anchor(source, offset), "discarding": discarding,
    }


def _validate_cursor(cursor: Any) -> None:
    if not isinstance(cursor, dict) or set(cursor) != {"device", "inode", "offset", "anchor", "discarding"}:
        raise ValueError("invalid cursor")
    if any(type(cursor[key]) is not int or cursor[key] < 0 for key in ("device", "inode", "offset")):
        raise ValueError("invalid cursor position")
    if not isinstance(cursor["anchor"], str) or not _HASH.fullmatch(cursor["anchor"]) or type(cursor["discarding"]) is not bool:
        raise ValueError("invalid cursor anchor")


def _resume(path: Path, cursor: dict[str, Any]) -> tuple[BinaryIO, dict[str, Any] | None]:
    source = _open_eve(path)
    metadata = os.fstat(source.fileno())
    next_cursor = None
    if (metadata.st_dev, metadata.st_ino) != (cursor["device"], cursor["inode"]):
        next_cursor = _cursor(source, 0)
        source.close()
        try:
            source = _open_eve(path.with_name(path.name + ".1"))
        except FileNotFoundError as exc:
            raise MonitorDeliveryError("unread EVE inode is missing after rotation; explicit resync is required") from exc
    try:
        metadata = os.fstat(source.fileno())
        if (metadata.st_dev, metadata.st_ino) != (cursor["device"], cursor["inode"]):
            raise MonitorDeliveryError("unread EVE inode is no longer retained as .1; explicit resync is required")
        if metadata.st_size < cursor["offset"] or _anchor(source, cursor["offset"]) != cursor["anchor"]:
            raise MonitorDeliveryError("EVE checkpoint changed or was truncated; explicit resync is required")
        source.seek(cursor["offset"])
        return source, next_cursor
    except BaseException:
        source.close()
        raise


def _notification(value: dict[str, Any], state: dict[str, Any], offset: int, line: bytes, now: int) -> dict[str, Any] | None:
    raw = value["alert"]
    signature_id = raw.get("signature_id")
    if type(signature_id) is not int or not 0 <= signature_id < 2**32:
        return None
    alert = {
        "signature_id": signature_id, "severity": raw["severity"],
        "signature": _field(raw.get("signature"), 240, "(unnamed alert)"),
        "category": _field(raw.get("category"), 128), "action": _field(raw.get("action"), 32),
        "timestamp": _field(value.get("timestamp"), 64),
        "proto": _field(value.get("proto"), 16),
    }
    for key in ("src_ip", "dest_ip"):
        try:
            alert[key] = str(ipaddress.ip_address(value[key]))
        except (KeyError, ValueError, TypeError):
            alert[key] = None
    for key in ("src_port", "dest_port"):
        port = value.get(key)
        alert[key] = port if type(port) is int and 0 <= port <= 65535 else None
    return validate_alert_event({
        "schema_version": 1, "event": "ids-alert", "sequence": state["sequence"] + 1,
        "generated_utc": _utc(now), "interface": state["interface"], "alert": alert,
        "source": {
            "forwarder_id": state["forwarder_id"], "device": state["cursor"]["device"],
            "inode": state["cursor"]["inode"], "offset": offset,
            "line_sha256": hashlib.sha256(line).hexdigest(),
        },
    })


def validate_alert_event(value: Any) -> dict[str, Any]:
    def invalid() -> None:
        raise MonitorDeliveryError("IDS alert delivery event is invalid")
    if not isinstance(value, dict) or set(value) != {
        "schema_version", "event", "sequence", "generated_utc", "interface", "alert", "source",
    }:
        invalid()
    if type(value["schema_version"]) is not int or value["schema_version"] != 1 or value["event"] != "ids-alert":
        invalid()
    if type(value["sequence"]) is not int or value["sequence"] < 1:
        invalid()
    try:
        if not value["generated_utc"].endswith("Z") or datetime.fromisoformat(value["generated_utc"].replace("Z", "+00:00")).tzinfo != timezone.utc:
            invalid()
    except (ValueError, AttributeError):
        invalid()
    interface = value["interface"]
    if not isinstance(interface, str) or re.fullmatch(r"[A-Za-z0-9_.:-]{1,15}", interface) is None:
        invalid()
    alert = value["alert"]
    if not isinstance(alert, dict) or set(alert) != {
        "signature_id", "severity", "signature", "category", "action", "timestamp", "proto",
        "src_ip", "dest_ip", "src_port", "dest_port",
    }:
        invalid()
    if type(alert["signature_id"]) is not int or not 0 <= alert["signature_id"] < 2**32:
        invalid()
    if type(alert["severity"]) is not int or not 1 <= alert["severity"] <= 4:
        invalid()
    for key, maximum in (("signature", 241), ("category", 129), ("action", 33), ("timestamp", 65), ("proto", 17)):
        item = alert[key]
        if not isinstance(item, str) or not 1 <= len(item) <= maximum or not all(ch.isprintable() for ch in item):
            invalid()
    for key in ("src_ip", "dest_ip"):
        try:
            if alert[key] is not None and (not isinstance(alert[key], str) or str(ipaddress.ip_address(alert[key])) != alert[key]):
                invalid()
        except ValueError:
            invalid()
    for key in ("src_port", "dest_port"):
        port = alert[key]
        if port is not None and (type(port) is not int or not 0 <= port <= 65535):
            invalid()
    source = value["source"]
    if not isinstance(source, dict) or set(source) != {"forwarder_id", "device", "inode", "offset", "line_sha256"}:
        invalid()
    try:
        if str(uuid.UUID(source["forwarder_id"])) != source["forwarder_id"]:
            invalid()
    except (ValueError, AttributeError, TypeError):
        invalid()
    if any(type(source[key]) is not int or source[key] < 0 for key in ("device", "inode", "offset")):
        invalid()
    if not isinstance(source["line_sha256"], str) or not _HASH.fullmatch(source["line_sha256"]):
        invalid()
    return dict(value)
