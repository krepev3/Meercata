"""Observe passive IDS route changes without configuring capture or contacting a collector."""
from __future__ import annotations

import time
from pathlib import Path

from meercata.errors import IdsOperationError
from meercata.health_config import load_health_config
from meercata.models import utc_now
from meercata.network_interfaces import detect_os_connection, interface_details, read_os_route
from meercata.paths import MeercataPaths


DEFAULT_INTERVAL = 5
STABLE_SECONDS = 15
MIN_SAMPLES = 3


def _read_target(name: str, root: Path) -> dict:
    target = interface_details(name, root)
    if target["kind"] == "virtual" or target["state"] != "up":
        return target
    # An unplug/replug can leave the same name and even occur between polls.
    # Recheck the index after reading carrier state to reject mixed devices.
    link = root / name
    try:
        changes = int((link / "carrier_changes").read_text())
        carrier = int((link / "carrier").read_text())
        index = int((link / "ifindex").read_text())
    except (OSError, ValueError) as exc:
        raise IdsOperationError("cannot read route interface carrier") from exc
    if index != target["ifindex"] or changes < 0 or carrier not in (0, 1):
        raise IdsOperationError("inconsistent route interface identity or carrier")
    return {**target, "carrier_changes": changes, "state": "up" if carrier else "down"}


class InterfaceWatch:
    """One foreground session. A stable mismatch is advisory, never an apply plan."""

    def __init__(self, paths: MeercataPaths, interval: int = DEFAULT_INTERVAL, *,
                 root: Path = Path("/sys/class/net"), route_reader=read_os_route):
        if type(interval) is not int or not 1 <= interval <= 10:
            raise IdsOperationError("watch interval must be from 1 to 10 seconds")
        self.paths = paths
        self.root = root
        self.interval = interval
        self.route_reader = route_reader
        self._configured = None
        self._configured_index = None
        self._candidate = None
        self._since = 0.0
        self._last = 0.0
        self._samples = 0

    def sample(self) -> dict:
        config = load_health_config(self.paths)
        if config.mode != "ids":
            raise IdsOperationError("interface watch requires passive IDS mode")
        detection = detect_os_connection(
            route_reader=self.route_reader,
            interface_reader=lambda name: _read_target(name, self.root),
        )
        # BOOTTIME includes laptop suspension. Time asleep is not a stable route.
        return self.observe(config.interface, detection, time.clock_gettime(time.CLOCK_BOOTTIME))

    def observe(self, configured: str, detection: dict, now: float) -> dict:
        if configured != self._configured:
            self._configured = configured
            self._configured_index = None
            self._candidate = None
        if not 0 < now - self._last <= 2 * self.interval:
            self._candidate = None
        self._last = now

        status = detection["status"]
        target = detection.get("target")
        name = detection["interface"]
        key = None
        if status != "detected":
            reason = {
                "no-connection": "Waiting for an active OS route.",
                "ambiguous": "Multiple routes disagree or have several possible interfaces.",
                "unsupported": "Route interface is unsupported or could not be verified.",
                "unavailable": "Route lookup was inconclusive.",
            }[status]
        elif target["kind"] not in {"wifi", "ethernet"}:
            status, reason = "unsupported", "Virtual routes need manual review."
        elif name == configured:
            if self._configured_index is None:
                self._configured_index = target["ifindex"]
            if self._configured_index != target["ifindex"]:
                status = "link-replaced"
                reason = "The configured name has a new interface index. Verify live capture."
            else:
                status, reason = "matched", "OS route matches the configured IDS interface."
        else:
            # Require a fresh window if either address family changes, including
            # transitions between single-stack and dual-stack connectivity.
            routes = tuple((r["family"], r["status"], r.get("interface")) for r in detection["routes"])
            key = (name, target["ifindex"], target["kind"], target["carrier_changes"], routes)

        if key is None or key != self._candidate:
            self._candidate = key
            self._since = now
            self._samples = 0
        elapsed = now - self._since
        if key is not None:
            self._samples += 1
            if elapsed >= STABLE_SECONDS and self._samples >= MIN_SAMPLES:
                status = "stable-mismatch"
                reason = "OS route differs from IDS configuration. Review capture and alert forwarding."
            else:
                status = "settling"
                reason = "Waiting for a stable route before reporting a persistent mismatch."

        return {
            "schema_version": 1, "generated_utc": utc_now(), "observation_only": True,
            "status": status, "reason": reason, "configured_interface": configured,
            "detected_interface": name, "target": target, "routes": detection["routes"],
            "uid": detection["uid"], "interval_seconds": self.interval,
            "candidate_samples": self._samples, "candidate_seconds": round(elapsed, 3),
            "minimum_samples": MIN_SAMPLES, "minimum_seconds": STABLE_SECONDS,
            "exit_code": 0 if status == "matched" else (3 if status == "unavailable" else 1),
        }


def render_observation(report: dict) -> str:
    target = report["target"]
    selected = f"{target['name']} (index {target['ifindex']})" if target else "-"
    progress = ""
    if report["candidate_samples"]:
        progress = f" | {report['candidate_samples']} samples over {report['candidate_seconds']:g}s"
    return (f"{report['generated_utc']}  {report['status'].upper()}  "
            f"configured={report['configured_interface']}  route={selected}{progress}  "
            f"{report['reason']}")
