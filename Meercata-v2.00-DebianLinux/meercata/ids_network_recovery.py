"""Opt-in, root-only recovery of passive capture after a link interruption."""
from __future__ import annotations

import argparse
from collections import deque
import copy
from dataclasses import asdict, dataclass
import json
import math
import os
from pathlib import Path
import stat
import sys
import time
import uuid

from meercata.audit import AuditLogger
from meercata.errors import IdsOperationError, LockHeldError, MeercataError
from meercata.health import HealthService, _suricata_processes
from meercata.health_config import _read_config, load_health_config
from meercata.ids_engine import trusted_hash
from meercata.locking import ControllerLock
from meercata.models import Actor, TransactionState, utc_now
from meercata.paths import MeercataPaths, ensure_secure_directory
from meercata.privileged_ids import IdsBackend, identity, running
from meercata.privileged_nftables import NftablesCommandBackend
from meercata.privileged_rules import _atomic_json_write, _read_json

UNIT = "suricata.service"
POLICY_FILE = "ids-network-recovery.toml"
MAX_AUDIT_BYTES = 16 * 1024 * 1024


class CaptureVerificationError(IdsOperationError):
    """Keep bounded diagnostics when a recovery cannot pass its health gate."""

    def __init__(self, observation):
        message = "new capture did not verify with advancing zero-drop samples"
        if observation.get("reason") == "stream-gaps-degraded":
            message = "new capture did not verify because TCP reassembly gaps remained degraded"
        super().__init__(message)
        self.observation = observation


def number(value, label):
    if type(value) not in (int, float) or not math.isfinite(value) or value < 0:
        raise IdsOperationError(f"{label} must be finite and nonnegative")
    return value


@dataclass(frozen=True)
class RecoveryLimits:
    stable_seconds: float = 15
    startup_grace_seconds: float = 20
    maximum_sample_gap_seconds: float = 30
    minimum_sample_seconds: float = 5
    episode_seconds: float = 300
    bad_intervals: int = 3
    minimum_packets: int = 10
    drop_percent: float = 5
    cooldown_seconds: float = 300
    maximum_restarts_per_hour: int = 2
    verification_seconds: float = 90
    stream_gap_grace_seconds: float = 120


@dataclass(frozen=True)
class Link:
    up: bool
    ifindex: int
    changes: int

    def validate(self):
        if (type(self.up) is not bool or type(self.ifindex) is not int or self.ifindex < 0
                or type(self.changes) is not int or self.changes < 0):
            raise IdsOperationError("invalid interface observation")


@dataclass(frozen=True)
class Counters:
    source: str
    packets: int
    drops: int
    at: float

    def validate(self):
        if self.source not in {"iface-stat", "dump-counters"}:
            raise IdsOperationError("unknown capture counter source")
        if (type(self.packets) is not int or type(self.drops) is not int
                or not 0 <= self.drops <= self.packets):
            raise IdsOperationError("invalid capture counters")
        number(self.at, "counter timestamp")


def initial_state(attempts=None):
    return {"schema_version": 1, "context": None, "link": None,
            "episode": False, "up_since": None, "episode_since": None,
            "sample": None, "bad": 0, "loss_intervals": [], "attempted": False,
            "attempts": list(attempts or []), "pending": None}


def validate_state(state):
    if not isinstance(state, dict) or set(state) != set(initial_state()):
        raise IdsOperationError("invalid network-recovery state keys")
    if type(state["schema_version"]) is not int or state["schema_version"] != 1:
        raise IdsOperationError("invalid network-recovery state version")
    context = state["context"]
    if context is not None and (
        not isinstance(context, list) or len(context) != 4
        or any(not isinstance(v, str) or not v or len(v) > 256 for v in context)
    ):
        raise IdsOperationError("invalid recovery context")
    if state["link"] is not None:
        Link(**state["link"]).validate()
    if state["sample"] is not None:
        Counters(**state["sample"]).validate()
    if any(type(state[key]) is not bool for key in ("episode", "attempted")):
        raise IdsOperationError("invalid recovery episode flags")
    if type(state["bad"]) is not int or not 0 <= state["bad"] <= 10000:
        raise IdsOperationError("invalid bad-interval count")
    for key in ("up_since", "episode_since"):
        if state[key] is not None:
            number(state[key], key)
    if state["pending"] is not None:
        if not isinstance(state["pending"], str) or str(uuid.UUID(state["pending"])) != state["pending"]:
            raise IdsOperationError("invalid pending recovery ID")
    intervals = state["loss_intervals"]
    if not isinstance(intervals, list) or len(intervals) > 3:
        raise IdsOperationError("invalid recovery loss evidence")
    for row in intervals:
        if not isinstance(row, dict) or set(row) != {"at", "packets", "drops"}:
            raise IdsOperationError("invalid loss interval")
        number(row["at"], "loss interval timestamp")
        if (type(row["packets"]) is not int or type(row["drops"]) is not int
                or not 0 < row["drops"] <= row["packets"]):
            raise IdsOperationError("invalid interval counter deltas")
    if len(intervals) != min(state["bad"], 3):
        raise IdsOperationError("persistent loss count does not match its evidence")
    attempts = state["attempts"]
    if not isinstance(attempts, list) or len(attempts) > 100:
        raise IdsOperationError("invalid recovery attempt history")
    for row in attempts:
        if not isinstance(row, dict) or set(row) != {"boot_id", "boot_seconds", "unix_seconds"}:
            raise IdsOperationError("invalid recovery attempt")
        if not isinstance(row["boot_id"], str) or len(row["boot_id"]) > 64:
            raise IdsOperationError("invalid attempt boot identity")
        number(row["boot_seconds"], "attempt boot timestamp")
        number(row["unix_seconds"], "attempt wall timestamp")


def decide(state, *, context, link, uptime, now, unix_now, counters, limits=RecoveryLimits()):
    """Pure decision: restart only for fresh persistent loss in a link episode."""
    validate_state(state)
    link.validate()
    number(now, "boot clock")
    number(unix_now, "wall clock")
    number(uptime, "sensor uptime")
    if counters is not None:
        counters.validate()
        if counters.at != now:
            raise IdsOperationError("counter timestamp does not match this observation")
    result = copy.deepcopy(state)
    if result["pending"]:
        return result, "operator-review-required"
    if result["context"] != context:
        result = initial_state(result["attempts"])
        result.update(context=context, link=asdict(link), up_since=now if link.up else None,
                      episode=not link.up)
        return result, "baseline"
    previous_link = Link(**result["link"])
    changed = (previous_link.ifindex != link.ifindex or previous_link.changes != link.changes
               or previous_link.up != link.up)
    result["link"] = asdict(link)
    if changed:
        result.update(episode=True, up_since=now if link.up else None,
                      episode_since=now if link.up else None, sample=None, bad=0,
                      loss_intervals=[], attempted=False)
    if not link.up:
        result.update(up_since=None, sample=None, bad=0, loss_intervals=[])
        return result, "waiting-for-link"
    if not result["episode"] or result["attempted"]:
        return result, "observing"
    if result["up_since"] is None:
        result.update(up_since=now, episode_since=now)
    if now - result["up_since"] > limits.episode_seconds:
        result.update(episode=False, sample=None, bad=0, loss_intervals=[])
        return result, "episode-expired"
    if now - result["up_since"] < limits.stable_seconds or uptime < limits.startup_grace_seconds:
        result.update(sample=None, bad=0, loss_intervals=[])
        return result, "settling"
    if counters is None:
        result.update(sample=None, bad=0, loss_intervals=[])
        return result, "capture-unverified"
    previous = Counters(**result["sample"]) if result["sample"] else None
    result["sample"] = asdict(counters)
    if previous is None:
        return result, "counter-baseline"
    gap = now - previous.at
    if 0 < gap < limits.minimum_sample_seconds:
        result["sample"] = asdict(previous)
        return result, "waiting-for-sample"
    if (not 0 < gap <= limits.maximum_sample_gap_seconds or counters.source != previous.source
            or counters.packets < previous.packets or counters.drops < previous.drops):
        result["bad"] = 0
        result["loss_intervals"] = []
        return result, "counter-baseline-reset"
    packets, drops = counters.packets - previous.packets, counters.drops - previous.drops
    if drops > packets:
        result["bad"] = 0
        result["loss_intervals"] = []
        return result, "capture-unverified"
    bad = packets >= limits.minimum_packets and drops > 0 and 100 * drops / packets >= limits.drop_percent
    result["bad"] = min(result["bad"] + 1, 10000) if bad else 0
    result["loss_intervals"] = (
        (result["loss_intervals"] + [{"at": now, "packets": packets, "drops": drops}])[-3:]
        if bad else []
    )
    if result["bad"] < limits.bad_intervals:
        return result, "sampling-loss" if bad else "capture-healthy"
    attempts = result["attempts"]
    if any(row["unix_seconds"] > unix_now for row in attempts):
        return result, "clock-review-required"
    result["attempts"] = attempts = [row for row in attempts if unix_now - row["unix_seconds"] < 3600]
    if len(attempts) >= limits.maximum_restarts_per_hour:
        return result, "restart-budget-exhausted"
    if any(row["boot_id"] == context[0] and now - row["boot_seconds"] < limits.cooldown_seconds
           for row in attempts):
        return result, "cooldown"
    return result, "restart"


class RecoveryBackend:
    """Only the fixed distribution passive IDS service can be restarted."""

    def __init__(self, paths, *, runner_factory=None):
        self.paths = paths
        self.production = paths == MeercataPaths.production()
        self.ids = IdsBackend(paths, **({"runner_factory": runner_factory} if runner_factory else {}))
        self.health_service = HealthService.from_paths(paths)

    def runtime(self):
        value = self.ids.show(UNIT)
        # The normal IDS properties omit ExecMainStartTimestampMonotonic.
        result = self.ids._run("network-recovery.start-time", (
            "/usr/bin/systemctl", "show", UNIT, "--value",
            "--property=ExecMainStartTimestampMonotonic"))
        started = result.stdout.strip()
        if not started.isascii() or not started.isdecimal():
            raise IdsOperationError("invalid supervised sensor start timestamp")
        # systemd timestamps use MONOTONIC; the guard uses suspend-aware BOOTTIME.
        offset = time.clock_gettime(time.CLOCK_BOOTTIME) - time.monotonic()
        value["started_boot_seconds"] = int(started) / 1_000_000 + offset
        return value

    def link(self, interface):
        base = Path("/sys/class/net") / interface
        try:
            index = int((base / "ifindex").read_text().strip())
            changes = int((base / "carrier_changes").read_text().strip())
            # carrier returns EINVAL on an administratively down interface.
            up = ((base / "operstate").read_text().strip() == "up"
                  and (base / "carrier").read_text().strip() == "1")
        except FileNotFoundError:
            return Link(False, 0, 0)
        except (OSError, ValueError) as exc:
            raise IdsOperationError("cannot inspect configured interface carrier safely") from exc
        value = Link(up, index, changes)
        value.validate()
        return value

    def health(self):
        return self.health_service.collect().to_dict()

    def verify_target(self, current, config):
        if not running(current) or current.get("Type") != "notify":
            raise IdsOperationError("the sensor is no longer active and ready")
        for unit in ("meercata-suricata-ids.service", "meercata-ips.target",
                     "meercata-suricata-ips.service", "meercata-ips-activate.service",
                     "meercata-ips-guard.service"):
            other = self.ids.show(unit)
            if other.get("ActiveState") not in {"inactive", "failed"} or other.get("MainPID", "0") != "0":
                raise IdsOperationError("another IDS/IPS operation is active")
        if NftablesCommandBackend(runner_factory=self.ids.runner_factory).read_table() is not None:
            raise IdsOperationError("an inet meercata table exists; recovery refuses inline state")
        if set(_suricata_processes(Path("/proc"))) != {int(current["MainPID"])}:
            raise IdsOperationError("another Suricata process exists")
        if self.production:
            from meercata.debian_lifecycle import _load_installed_manifest, _verify_installed_payload
            _verify_installed_payload(_load_installed_manifest(), require_root_owner=True)
            expected = Path("/usr/lib/systemd/system/suricata.service")
            allowed_override = "/usr/lib/systemd/system/suricata.service.d/50-meercata-production.conf"
            if (Path(current.get("FragmentPath", "")).resolve() != expected.resolve()
                    or current.get("NeedDaemonReload") != "no"
                    or current.get("DropInPaths", "").split() != [allowed_override]):
                raise IdsOperationError("the distribution IDS unit has an unexpected override/source")
            trusted_hash(expected, production=True)
            pid = int(current["MainPID"])
            executable = Path(f"/proc/{pid}/exe").resolve(strict=True)
            if executable != Path("/usr/bin/suricata").resolve(strict=True):
                raise IdsOperationError("the supervised executable is not Suricata")
            argv = Path(f"/proc/{pid}/cmdline").read_bytes().split(b"\0")
            if (not any(arg in {b"--af-packet", ("--af-packet=" + config.interface).encode()} for arg in argv)
                    or any(arg == b"-q" or arg.startswith(b"--nfq") for arg in argv)):
                raise IdsOperationError("the supervised sensor is not fixed passive AF_PACKET capture")

    def try_restart(self):
        self.ids._run("network-recovery.try-restart",
                      ("/usr/bin/systemctl", "try-restart", UNIT), timeout=170)


def capture_counters(report, config, runtime, now):
    checks = {row["id"]: row for row in report.get("checks", [])}
    required = {"configuration", "service", "process", "interface", "suricata_socket",
                "capture_mode", "capture_interface", "eve_freshness", "packet_loss",
                "disk", "memory", "suricata_memcap"}
    if not required <= checks.keys() or report.get("mode") != "ids":
        return None
    for key in required - {"packet_loss"}:
        if checks[key].get("status") != "healthy":
            return None
    if (checks["capture_mode"].get("observed") != "AF_PACKET_DEV"
            or checks["capture_interface"].get("observed") != [config.interface]
            or (checks["process"].get("observed") or {}).get("pids") != [int(runtime["MainPID"])]):
        return None
    loss = checks["packet_loss"].get("observed")
    if checks["packet_loss"].get("status") == "unknown" or not isinstance(loss, dict):
        return None
    value = Counters(loss.get("source"), loss.get("packets"), loss.get("drops"), now)
    value.validate()
    return value


class NetworkRecovery:
    def __init__(self, paths, *, backend=None, clock=None, unix_clock=time.time,
                 sleeper=time.sleep, limits=RecoveryLimits(), audit=None):
        self.paths, self.production = paths, paths == MeercataPaths.production()
        if self.production and os.geteuid() != 0:
            raise IdsOperationError("network recovery requires effective root")
        self.backend = backend
        self.clock = clock or (lambda: time.clock_gettime(time.CLOCK_BOOTTIME))
        self.unix_clock, self.sleeper, self.limits = unix_clock, sleeper, limits
        self.directory = paths.privileged_state_dir / "network-recovery"
        self.state_file = self.directory / "state.json"
        self.audit = audit or AuditLogger(paths.privileged_audit_file)
        self.actor = Actor(os.geteuid(), os.getegid(), "ids-network-recovery", os.getpid())

    def enabled(self):
        path = self.paths.config_dir / POLICY_FILE
        if trusted_hash(path, production=self.production, missing_ok=True) is None:
            return False
        raw = _read_config(path)
        if (set(raw) != {"schema_version", "enabled"} or type(raw["schema_version"]) is not int
                or raw["schema_version"] != 1 or type(raw["enabled"]) is not bool):
            raise IdsOperationError("recovery policy requires only schema_version=1 and enabled=true/false")
        return raw["enabled"]

    def prepare(self):
        ensure_secure_directory(self.paths.privileged_state_dir, mode=0o700)
        ensure_secure_directory(self.directory, mode=0o700)
        ensure_secure_directory(self.paths.privileged_audit_file.parent, mode=0o700)
        for directory in (self.paths.privileged_state_dir, self.directory,
                          self.paths.privileged_audit_file.parent):
            meta = directory.lstat()
            if self.production and (meta.st_uid != 0 or stat.S_IMODE(meta.st_mode) != 0o700):
                raise IdsOperationError("recovery storage must be root-owned mode 0700")

    def load(self):
        if not self.state_file.exists() and not self.state_file.is_symlink():
            return initial_state()
        self.private_hash(self.state_file)
        value = dict(_read_json(self.state_file, "network-recovery state"))
        validate_state(value)
        return value

    def private_hash(self, path):
        return trusted_hash(path, production=self.production, allow_root_sticky_parents=True)

    def save(self, state):
        validate_state(state)
        _atomic_json_write(self.state_file, state, self.directory, mode=0o600)

    def fingerprints(self):
        files = (self.paths.controller_config_file, self.paths.suricata_config_file,
                 self.paths.suricata_rules_dir / "suricata.rules",
                 self.paths.config_dir / POLICY_FILE)
        return {str(p): trusted_hash(p, production=self.production) for p in files}

    def no_pending_transactions(self):
        directories = (self.paths.privileged_transactions_dir,
                       self.paths.privileged_state_dir / "ids" / "transactions")
        for directory in directories:
            if not directory.exists():
                continue
            count = 0
            for path in directory.glob("*.json"):
                count += 1
                if count > 10000:
                    raise IdsOperationError("transaction inventory needs retention review")
                self.private_hash(path)
                value = _read_json(path, "authoritative transaction")
                phase = TransactionState(value["state"])
                if not phase.terminal or phase == TransactionState.RECOVERY_FAILED:
                    raise IdsOperationError("an authoritative transaction needs recovery")

    def log(self, event, data):
        if self.paths.privileged_audit_file.exists():
            self.private_hash(self.paths.privileged_audit_file)
            if self.paths.privileged_audit_file.stat().st_size > MAX_AUDIT_BYTES:
                raise IdsOperationError("privileged audit needs retention review before automatic recovery")
        self.audit.record(event, actor=self.actor, outcome=data.get("phase", "recorded"),
                          operation="ids.network-recovery", data=data)

    def check(self):
        policy_hash = trusted_hash(self.paths.config_dir / POLICY_FILE,
                                   production=self.production, missing_ok=True)
        if not self.enabled():
            return {"schema_version": 1, "status": "disabled"}
        config_hash = trusted_hash(self.paths.controller_config_file, production=self.production)
        config = load_health_config(self.paths)
        if config.mode != "ids" or config.systemd_unit != UNIT:
            raise IdsOperationError("network recovery supports only distribution-service passive IDS")
        self.prepare()
        lock = ControllerLock(self.paths.controller_lock_file)
        try:
            lock.acquire("ids.network-recovery")
        except LockHeldError:
            return {"schema_version": 1, "status": "controller-busy"}
        with lock:
            if (trusted_hash(self.paths.controller_config_file, production=self.production) != config_hash
                    or trusted_hash(self.paths.config_dir / POLICY_FILE, production=self.production) != policy_hash):
                raise IdsOperationError("configuration changed while entering recovery check")
            state = self.load()
            if state["pending"]:
                return {"schema_version": 1, "status": "operator-review-required",
                        "recovery_id": state["pending"]}
            backend = self.backend or RecoveryBackend(self.paths)
            current = backend.runtime()
            if not running(current):
                self.save(initial_state(state["attempts"]))
                return {"schema_version": 1, "status": "sensor-not-running"}
            boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
            context = [boot_id, config_hash + policy_hash, current["MainPID"], current["InvocationID"]]
            now, unix_now = self.clock(), self.unix_clock()
            link = backend.link(config.interface)
            counters = None
            if link.up and now - current["started_boot_seconds"] >= self.limits.startup_grace_seconds:
                counters = capture_counters(backend.health(), config, current, now)
            updated, action = decide(state, context=context, link=link, now=now,
                                     unix_now=unix_now, counters=counters,
                                     uptime=max(0, now - current["started_boot_seconds"]),
                                     limits=self.limits)
            self.save(updated)
            if action != "restart":
                return {"schema_version": 1, "status": action, "bad_intervals": updated["bad"]}
            self.no_pending_transactions()
            backend.verify_target(current, config)
            fingerprints = self.fingerprints()
            latest = backend.runtime()
            if identity(latest) != identity(current) or not running(latest) or backend.link(config.interface) != link:
                raise IdsOperationError("sensor or link changed before recovery")
            if (self.fingerprints() != fingerprints
                    or fingerprints[str(self.paths.controller_config_file)] != config_hash
                    or fingerprints[str(self.paths.config_dir / POLICY_FILE)] != policy_hash
                    or not self.enabled()):
                raise IdsOperationError("configuration changed before recovery")
            return self.recover(updated, current, config, backend, fingerprints, context, now, unix_now)

    def recover(self, state, before, config, backend, fingerprints, context, now, unix_now):
        recovery_id = str(uuid.uuid4())
        receipt_file = self.directory / (recovery_id + ".json")
        receipt = {"schema_version": 1, "recovery_id": recovery_id, "phase": "prepared",
                   "created_utc": utc_now(), "before": identity(before),
                   "failing_observation": copy.deepcopy(state), "protected_files": fingerprints}
        _atomic_json_write(receipt_file, receipt, self.directory, mode=0o600)
        self.log("ids.network_recovery.requested", receipt)
        state["pending"], state["attempted"] = recovery_id, True
        state["attempts"].append({"boot_id": context[0], "boot_seconds": now, "unix_seconds": unix_now})
        self.save(state)
        # An interruption after this intent is durable must never cause an automatic retry.
        try:
            backend.try_restart()
            after = backend.runtime()
            if not running(after) or identity(after) == identity(before):
                raise IdsOperationError("try-restart did not produce a new active sensor")
            verified = self.verify_capture(after, config, backend, fingerprints, Link(**state["link"]))
            receipt.update(phase="verified", after=identity(after), verification=verified)
            _atomic_json_write(receipt_file, receipt, self.directory, mode=0o600)
            self.log("ids.network_recovery.verified", receipt)
            state["pending"] = None
            state["context"] = [context[0], context[1], after["MainPID"], after["InvocationID"]]
            state.update(sample=None, bad=0, loss_intervals=[])
            self.save(state)
            return {"schema_version": 1, "status": "recovered", "recovery_id": recovery_id,
                    "before": identity(before), "after": identity(after), "verification": verified}
        except BaseException as exc:
            receipt.update(phase="operator-review-required", error=f"{type(exc).__name__}: {str(exc)[:1200]}")
            if isinstance(exc, CaptureVerificationError):
                receipt["verification_last_observation"] = exc.observation
            _atomic_json_write(receipt_file, receipt, self.directory, mode=0o600)
            self.log("ids.network_recovery.failed", receipt)
            raise

    def verify_capture(self, expected, config, backend, fingerprints, expected_link):
        deadline = self.clock() + self.limits.verification_seconds
        recent = deque()
        window = self.limits.maximum_sample_gap_seconds
        grace_used = False
        progressing = False
        last_observation = {"reason": "startup-grace", "expected_pid": expected["MainPID"]}
        while True:
            now = self.clock()
            if now >= deadline:
                # A cumulative TCP gap warning can outlast the restart window.
                # Give only proven, loss-free capture one extra observation window.
                if (grace_used or not progressing or not any(row[2] for row in recent)
                        or now - recent[-1][0].at > window
                        or now >= deadline + self.limits.stream_gap_grace_seconds):
                    break
                grace_used = True
                deadline += self.limits.stream_gap_grace_seconds
            current = backend.runtime()
            if not running(current) or identity(current) != identity(expected):
                raise IdsOperationError("sensor changed during capture verification")
            if (not expected_link.up or backend.link(config.interface) != expected_link
                    or self.fingerprints() != fingerprints):
                raise IdsOperationError("link/configuration changed during capture verification")
            if self.clock() - current["started_boot_seconds"] < self.limits.startup_grace_seconds:
                self.sleeper(1)
                continue
            report = backend.health()
            sample = capture_counters(report, config, current, self.clock())
            checks = {row["id"]: row for row in report.get("checks", [])}
            pids = (checks.get("process", {}).get("observed") or {}).get("pids")
            decoder = (checks.get("packet_progress", {}).get("observed") or {}).get("packets")
            last_observation = {
                "reason": "awaiting-advancing-zero-drop-pair",
                "expected_pid": expected["MainPID"],
                "observed_pids": pids[:16] if isinstance(pids, list) else None,
                "health_status": report.get("status"),
                "health_exit_code": report.get("exit_code"),
                "unhealthy_checks": [
                    {"id": str(row.get("id", ""))[:64], "status": row.get("status"),
                     "summary": str(row.get("summary", ""))[:300]}
                    for row in report.get("checks", [])
                    if row.get("required", True) and row.get("status") != "healthy"
                ][:20],
                "sample": asdict(sample) if sample is not None else None,
                "decoder_packets": decoder,
                "stream_gap_grace_used": grace_used,
            }
            unhealthy = last_observation["unhealthy_checks"]
            stream = checks.get("stream_gaps", {})
            observed = stream.get("observed")
            gaps = observed.get("gaps") if isinstance(observed, dict) else None
            healthy = (report.get("status") == "healthy" and report.get("exit_code") == 0
                       and not unhealthy and stream.get("status") == "healthy"
                       and type(gaps) is int and gaps >= 0)
            gap_only = (report.get("status") == "degraded" and report.get("exit_code") == 1
                        and len(unhealthy) == 1 and unhealthy[0]["id"] == "stream_gaps"
                        and unhealthy[0]["status"] == "degraded" and type(gaps) is int and gaps > 0)
            if gap_only:
                last_observation["reason"] = "stream-gaps-degraded"
            if grace_used and self.clock() >= deadline:
                break
            if (healthy or gap_only) and sample is not None and sample.drops == 0:
                if type(decoder) is not int or decoder < 0:
                    raise IdsOperationError("verification lacks decoder packet counters")
                if recent:
                    last, last_decoder, _ = recent[-1]
                    if (sample.source != last.source or sample.packets < last.packets
                            or decoder < last_decoder or sample.at <= last.at):
                        raise CaptureVerificationError(last_observation)
                recent.append((sample, decoder, gap_only))
                while sample.at - recent[0][0].at > window:
                    recent.popleft()
                progressing = sample.packets > recent[0][0].packets and decoder > recent[0][1]
            else:
                recent.clear()
                progressing = False
            if grace_used and not progressing:
                break
            if healthy and len(recent) >= 2:
                previous, previous_decoder, previous_warning = recent[-2]
                if not previous_warning and sample.packets > previous.packets and decoder > previous_decoder:
                    final = backend.runtime()
                    if (not running(final) or identity(final) != identity(expected)
                            or backend.link(config.interface) != expected_link
                            or self.fingerprints() != fingerprints):
                        raise IdsOperationError("sensor, link or configuration changed at verification")
                    if self.clock() >= deadline:
                        continue
                    return {"status": "healthy", "first": asdict(previous), "last": asdict(sample),
                            "first_decoder_packets": previous_decoder, "last_decoder_packets": decoder,
                            "stream_gap_grace_used": grace_used}
            self.sleeper(max(0, min(5, deadline - self.clock())))
        raise CaptureVerificationError(last_observation)

    def status(self):
        return {"schema_version": 1, "status": "enabled" if self.enabled() else "disabled",
                "state": self.load()}

    def acknowledge(self):
        self.prepare()
        lock = ControllerLock(self.paths.controller_lock_file)
        lock.acquire("ids.network-recovery.acknowledge")
        with lock:
            state = self.load()
            self.log("ids.network_recovery.acknowledged", {"phase": "operator-acknowledged",
                                                         "pending": state["pending"]})
            self.save(initial_state(state["attempts"]))
        return {"schema_version": 1, "status": "acknowledged", "restart_budget_preserved": True}


def main(argv=None, *, paths=None, stdout=None, stderr=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("check", "status", "acknowledge"))
    args = parser.parse_args(argv)
    try:
        guard = NetworkRecovery(paths or MeercataPaths.production())
        result = getattr(guard, args.action)()
        print(json.dumps(result, sort_keys=True, allow_nan=False), file=stdout or sys.stdout)
        return 2 if result["status"] in {"operator-review-required", "clock-review-required"} else 0
    except (MeercataError, OSError, ValueError, KeyError, TypeError) as exc:
        print(f"meercata-ids-network-recovery: {type(exc).__name__}: {str(exc)[:1200]}",
              file=stderr or sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
