"""Bounded passive-IDS health soak with a small default-gateway heartbeat."""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timedelta, timezone
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

MAX_LOG_BYTES = 64 * 1024 * 1024
HEARTBEAT_SECONDS = 10


class Incomplete(RuntimeError):
    pass


def utc():
    return datetime.now(timezone.utc).isoformat()


def boot_clock():
    return time.clock_gettime(time.CLOCK_BOOTTIME)


def atomic_json(path, value):
    fd, temporary = tempfile.mkstemp(prefix=".soak-report-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(value, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def command(argv, timeout=10):
    result = subprocess.run(argv, check=True, capture_output=True, text=True, timeout=timeout)
    return result.stdout


def sensor_identity(unit):
    return dict(line.split("=", 1) for line in command([
        "/usr/bin/systemctl", "show", unit, "--no-pager",
        "--property=ActiveState,SubState,MainPID,InvocationID,NRestarts",
    ]).splitlines() if "=" in line)


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def snapshot(unit):
    versions = command([
        "/usr/bin/dpkg-query", "-W", "-f=" + "$" + "{Package} " + "$" + "{Version}\n",
        "meercata", "suricata",
    ]).splitlines()
    paths = ("/etc/meercata/meercata.toml", "/etc/suricata/suricata.yaml",
             "/var/lib/suricata/rules/suricata.rules", "/usr/lib/meercata/package-manifest.json",
             "/etc/logrotate.d/suricata")
    return {"sensor": sensor_identity(unit), "package_versions": versions,
            "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
            "protected_sha256": {name: file_digest(Path(name)) for name in paths}}


def gateway_from_routes(routes):
    values = {row.get("gateway") for row in routes if row.get("gateway")}
    if len(values) != 1:
        raise RuntimeError("A unique IPv4 default gateway is required for the LAN heartbeat.")
    value = next(iter(values))
    if not isinstance(value, str):
        raise RuntimeError("The kernel gateway must be an IPv4 address string.")
    address = ipaddress.IPv4Address(value)
    if address.is_loopback or address.is_multicast or address.is_unspecified:
        raise RuntimeError("The default-gateway heartbeat target is not a usable IPv4 peer.")
    return str(address)


def observed(report, check_id):
    return next(row["observed"] for row in report["checks"] if row["id"] == check_id)


class Statistics:
    """Aggregate without retaining all raw samples in memory."""

    def __init__(self, gap_limit, window_start=0.0):
        self.gap_limit = gap_limit
        self.window_start = window_start
        self.counts = Counter()
        self.count = 0
        self.first_loss = self.last_loss = None
        self.first_rss = self.last_rss = self.rss_peak = self.cpu_peak = None
        self.last_clock = None
        self.max_gap = 0.0
        self.counters_consistent = True

    def add(self, report, sampled_clock):
        self.count += 1
        self.counts[report["status"]] += 1
        if self.last_clock is not None:
            gap = sampled_clock - self.last_clock
            self.max_gap = max(self.max_gap, gap)
            if gap < 0 or gap > self.gap_limit:
                raise Incomplete("Sampling gap exceeded the declared limit; suspend or interruption invalidates continuous observation.")
        if report["status"] != "healthy" or report["exit_code"] != 0:
            problems = [f'{row["id"]}: {row["summary"]}' for row in report["checks"]
                        if row["required"] and row["status"] != "healthy"]
            raise RuntimeError("Health left its healthy state: " + "; ".join(problems))
        loss = observed(report, "packet_loss")
        if loss["source"] not in {"iface-stat", "dump-counters"}:
            raise RuntimeError("Capture counter provenance is unknown.")
        if any(type(loss[key]) is not int or loss[key] < 0 for key in ("packets", "drops")):
            raise RuntimeError("Capture counters must be nonnegative integers.")
        if self.first_loss is None:
            self.first_loss = dict(loss)
        if self.last_loss is not None:
            if loss["source"] != self.last_loss["source"]:
                self.counters_consistent = False
                raise RuntimeError("Capture counter source changed.")
            if any(loss[key] < self.last_loss[key] for key in ("packets", "drops")):
                self.counters_consistent = False
                raise RuntimeError("Capture counters reset.")
        self.last_loss = dict(loss)
        if loss["drops"] > self.first_loss["drops"]:
            raise RuntimeError("New capture drops were observed during the clean-soak profile.")
        resources = observed(report, "process_resources")
        rss, cpu = resources["rss_percent"], resources["cpu_percent"]
        if type(rss) not in (int, float) or not math.isfinite(rss) or not 0 <= rss <= 100:
            raise RuntimeError("RAM measurement is invalid.")
        if cpu is not None and (
            type(cpu) not in (int, float) or not math.isfinite(cpu) or cpu < 0
        ):
            raise RuntimeError("CPU measurement is invalid.")
        if self.first_rss is None:
            self.first_rss = rss
        self.last_rss = rss
        self.rss_peak = max(self.rss_peak if self.rss_peak is not None else rss, rss)
        if cpu is not None:
            self.cpu_peak = max(self.cpu_peak if self.cpu_peak is not None else cpu, cpu)
        self.last_loss, self.last_clock = dict(loss), sampled_clock

    def summary(self):
        packets = drops = None
        if self.counters_consistent and self.first_loss is not None and self.last_loss is not None:
            packets = self.last_loss["packets"] - self.first_loss["packets"]
            drops = self.last_loss["drops"] - self.first_loss["drops"]
        return {
            "health_reports": self.count, "health_status_counts": dict(self.counts),
            "maximum_sampling_gap_seconds": round(self.max_gap, 3),
            "allowed_sampling_gap_seconds": self.gap_limit,
            "observed_window_seconds": None if self.last_clock is None else round(
                self.last_clock - self.window_start, 3),
            "capture_counter_source": None if self.first_loss is None else self.first_loss["source"],
            "capture_counters_consistent": self.counters_consistent,
            "capture_packet_delta": packets, "capture_drop_delta": drops,
            "first_rss_percent_host_ram": self.first_rss, "last_rss_percent_host_ram": self.last_rss,
            "sampled_rss_peak_percent_host_ram": self.rss_peak,
            "sampled_cpu_peak_percent_one_core": self.cpu_peak,
        }

    def finish(self, elapsed, required):
        if (elapsed < required or self.last_clock is None
                or self.last_clock - self.window_start < required):
            raise Incomplete("The requested soak duration has not completed.")
        result = self.summary()
        if self.count < 2 or self.cpu_peak is None or not result["capture_packet_delta"]:
            raise Incomplete("Insufficient resource or capture-progress samples.")
        return result


def hours_value(value):
    hours = float(value)
    if not math.isfinite(hours) or not 1 / 60 <= hours <= 72:
        raise argparse.ArgumentTypeError("hours must be between 1/60 and 72")
    return hours


def interval_value(value):
    interval = int(value)
    if not 5 <= interval <= 300:
        raise argparse.ArgumentTypeError("interval must be between 5 and 300 seconds")
    return interval


def stop_heartbeat(process):
    if process is not None and process.poll() is None:
        process.send_signal(signal.SIGINT)
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=5)


def suspend_delta(initial_offset):
    return max(0.0, boot_clock() - time.monotonic() - initial_offset)


def observe(hours, interval):
    sys.dont_write_bytecode = True
    sys.path.insert(0, "/usr/lib/meercata/python")
    from meercata.health import HealthService
    from meercata.health_config import load_health_config
    from meercata.paths import MeercataPaths
    paths = MeercataPaths.production()
    config = load_health_config(paths)
    if config.mode != "ids":
        raise RuntimeError("This observer requires passive IDS mode.")
    routes = json.loads(command(["/usr/sbin/ip", "-j", "-4", "route", "show",
                                 "default", "dev", config.interface]))
    gateway = gateway_from_routes(routes)
    command(["/usr/bin/ping", "-n", "-c", "1", "-W", "2", "-s", "16",
             "-I", config.interface, gateway], timeout=5)
    before = snapshot(config.systemd_unit)
    if before["sensor"].get("ActiveState") != "active" or before["sensor"].get("SubState") != "running":
        raise RuntimeError("The configured sensor must already be running.")
    directory = Path(tempfile.mkdtemp(prefix="meercata-ids-soak-", dir="/var/tmp"))
    source = Path(__file__).read_bytes()
    (directory / "observer-source.py").write_bytes(source)
    seconds = hours * 3600
    started = boot_clock()
    initial_suspend_offset = boot_clock() - time.monotonic()
    deadline, next_due, next_inventory = started + seconds, started, started + 3600
    service = HealthService.from_paths(paths)
    stats = Statistics(2 * interval + 15, window_start=started)
    report = {
        "schema_version": 1, "status": "running", "started_utc": utc(),
        "planned_finish_utc": (datetime.now(timezone.utc) + timedelta(seconds=seconds)).isoformat(),
        "requested_hours": hours, "required_duration_seconds": seconds,
        "sample_interval_seconds": interval, "maximum_raw_log_bytes": MAX_LOG_BYTES,
        "interface": config.interface, "unit": config.systemd_unit,
        "source_sha256": hashlib.sha256(source).hexdigest(), "snapshot_before": before,
        "output_directory": str(directory), "heartbeat_target": gateway,
        "heartbeat_interval_seconds": HEARTBEAT_SECONDS, "heartbeat_payload_bytes": 16,
        "observed_suspend_seconds": 0.0,
        "limitations": [
            "Periodic health observations with a small default-gateway ICMP heartbeat; no controlled peak load.",
            "This measures passive IDS health/capture, not long-duration forwarding or human notifications.",
            "Sampling can miss transient conditions between observations; no maximum capacity or complete detection-coverage claim.",
            "The clean-soak criterion requires no newly observed capture drops and unchanged sensor/build/configuration identity.",
        ],
    }
    heartbeat, raw_bytes = None, 0
    print(f"Soak report: {directory / 'report.json'}", flush=True)
    print(f"Starting {hours:g}-hour passive IDS soak; interval {interval}s; small LAN heartbeat.", flush=True)
    try:
        with (directory / "health.jsonl").open("w") as raw, (
            directory / "heartbeat.log"
        ).open("w") as heartbeat_log, (directory / "heartbeat.stderr").open("w") as heartbeat_errors:
            heartbeat = subprocess.Popen([
                "/usr/bin/ping", "-n", "-W", "2", "-s", "16", "-i", str(HEARTBEAT_SECONDS),
                "-c", str(math.ceil(seconds / HEARTBEAT_SECONDS) + 3),
                "-w", str(math.ceil(seconds) + 60),
                "-I", config.interface, gateway,
            ], stdout=heartbeat_log, stderr=heartbeat_errors, start_new_session=True)
            report["heartbeat_pid"] = heartbeat.pid
            while True:
                now = boot_clock()
                if now < next_due:
                    time.sleep(min(next_due - now, 10))
                    continue
                if heartbeat.poll() is not None and now < deadline:
                    raise RuntimeError("The bounded LAN heartbeat exited before the soak completed.")
                suspended = suspend_delta(initial_suspend_offset)
                report["observed_suspend_seconds"] = round(suspended, 3)
                if suspended > 1:
                    raise Incomplete("System suspend was observed; the awake soak window is incomplete.")
                health = service.collect().to_dict()
                row = {"sampled_boot_seconds": now, "sampled_utc": utc(), "health": health}
                line = json.dumps(row, sort_keys=True, allow_nan=False) + "\n"
                encoded_size = len(line.encode())
                if stats.count == 0 and (math.ceil(seconds / interval) + 1) * encoded_size * 1.2 > MAX_LOG_BYTES:
                    raise Incomplete("The selected interval exceeds the raw-log budget; use a longer interval.")
                if raw_bytes + encoded_size > MAX_LOG_BYTES:
                    raise Incomplete("The raw health log reached its declared size bound.")
                raw.write(line)
                raw.flush()
                raw_bytes += encoded_size
                stats.add(health, now)
                if sensor_identity(config.systemd_unit) != before["sensor"]:
                    raise RuntimeError("Sensor state, PID, invocation or restart count changed.")
                elapsed = boot_clock() - started
                if now >= next_inventory or now >= deadline:
                    if snapshot(config.systemd_unit) != before:
                        raise RuntimeError("Boot, installed build, sensor or protected configuration changed.")
                    next_inventory = now + 3600
                report.update({"elapsed_seconds": round(elapsed, 3), "last_sample_utc": utc(),
                               "raw_health_bytes": raw_bytes, "summary": stats.summary()})
                atomic_json(directory / "report.json", report)
                print(f"{elapsed / 3600:.2f}/{hours:g} h; samples={stats.count}; "
                      f"capture delta={stats.summary()['capture_packet_delta']}; healthy", flush=True)
                if now >= deadline:
                    report["summary"] = stats.finish(elapsed, seconds)
                    break
                next_due = min(next_due + interval, deadline)
        report["status"] = "ids-health-soak-passed" if hours >= 24 else "ids-health-soak-trial-passed"
    except (KeyboardInterrupt, Incomplete) as exc:
        report["status"] = "ids-health-soak-incomplete"
        report["error"] = f"{type(exc).__name__}: {str(exc)[:1600]}"
    except Exception as exc:
        report["status"] = "ids-health-soak-failed"
        report["error"] = f"{type(exc).__name__}: {str(exc)[:1600]}"
    finally:
        try:
            stop_heartbeat(heartbeat)
            report["heartbeat_stopped"] = heartbeat is None or heartbeat.poll() is not None
        except Exception as exc:
            report["status"] = "ids-health-soak-failed"
            report["heartbeat_cleanup_error"] = type(exc).__name__
        report.update({"finished_utc": utc(), "elapsed_seconds": round(boot_clock() - started, 3),
                       "raw_health_bytes": raw_bytes, "summary": stats.summary()})
        try:
            report["snapshot_after"] = snapshot(config.systemd_unit)
            report["snapshot_unchanged"] = report["snapshot_after"] == before
            if not report["snapshot_unchanged"] and report["status"].endswith("-passed"):
                report["status"] = "ids-health-soak-failed"
                report["error"] = "Final identity/configuration snapshot changed."
        except Exception as exc:
            report["status"] = "ids-health-soak-failed"
            report["followup_error"] = type(exc).__name__
        try:
            atomic_json(directory / "report.json", report)
        except Exception as exc:
            report["status"] = "ids-health-soak-failed"
            report["report_write_error"] = type(exc).__name__
    return report


def interrupted(signum, frame):
    raise KeyboardInterrupt(f"signal {signum}")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--hours", type=hours_value, default=24)
    parser.add_argument("--interval", type=interval_value, default=60)
    args = parser.parse_args(argv)
    if os.geteuid() != 0:
        print(json.dumps({"status": "refused", "error": "Run from the root terminal for installed health access."}))
        return 1
    for kind in (signal.SIGTERM, signal.SIGHUP):
        signal.signal(kind, interrupted)
    try:
        report = observe(args.hours, args.interval)
        print(json.dumps(report, indent=2, sort_keys=True, allow_nan=False))
        return 0 if report["status"].endswith("-passed") else 1
    except Exception as exc:
        print(json.dumps({"status": "refused", "error": f"{type(exc).__name__}: {str(exc)[:1600]}"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
