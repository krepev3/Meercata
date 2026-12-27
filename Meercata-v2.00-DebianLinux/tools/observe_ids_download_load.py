"""Observe IDS health during three bounded HTTPS download profiles.

Requests 135,000,000 payload bytes in total, at 1/3/5 Mbps for about two
minutes each. Download bodies go to /dev/null; only measurements are saved.
No sensor, timer, configuration, credential or firewall setting is changed.
"""
from __future__ import annotations

import argparse
from collections import Counter
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time

URL = "https://fsn1-speed.hetzner.com/100MB.bin"
PROFILES = ((1, 125_000, 15_000_000), (3, 375_000, 45_000_000), (5, 625_000, 75_000_000))


def utc():
    return datetime.now(timezone.utc).isoformat()


def sensor_identity(unit):
    result = subprocess.run([
        "/usr/bin/systemctl", "show", unit, "--no-pager",
        "--property=ActiveState,SubState,MainPID,InvocationID,NRestarts",
    ], check=True, capture_output=True, text=True, timeout=10)
    return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)


def protected_hashes():
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in (
        Path("/etc/meercata/meercata.toml"), Path("/etc/suricata/suricata.yaml"),
        Path("/var/lib/suricata/rules/suricata.rules"))}


def check_observed(report, check_id):
    return next(check["observed"] for check in report["checks"] if check["id"] == check_id)


def collect_sample(service, stream, samples, label):
    report = service.collect().to_dict()
    row = {"profile_mbps": label, "sampled_utc": utc(), "health": report}
    stream.write(json.dumps(row, sort_keys=True) + "\n")
    stream.flush()
    samples.append(row)
    if report["status"] != "healthy" or report["exit_code"] != 0:
        problems = [f'{c["id"]}: {c["summary"]}' for c in report["checks"]
                    if c["required"] and c["status"] != "healthy"]
        raise RuntimeError("Health left its healthy state: " + "; ".join(problems))


def validate_transfer(row):
    if row["curl_exit_code"] != 0 or row["http_status"] != 206:
        raise RuntimeError("Download failed or the server did not honor the bounded byte range.")
    if row["downloaded_bytes"] != row["requested_bytes"]:
        raise RuntimeError("Download byte count does not match the requested profile.")
    speed = row["bytes_per_second"]
    if (not math.isfinite(row["seconds"]) or row["seconds"] <= 0
            or not math.isfinite(speed) or not .9 <= speed / row["limit_bytes_per_second"] <= 1.15):
        raise RuntimeError("The requested download rate was not achieved; retain this as a limited profile.")


def summarize(samples):
    if not samples:
        raise RuntimeError("No health samples were collected.")
    reports = [row["health"] for row in samples]
    counts = dict(Counter(report["status"] for report in reports))
    if counts != {"healthy": len(reports)}:
        raise RuntimeError("At least one sampled health report was not healthy.")
    loss = [check_observed(report, "packet_loss") for report in reports]
    if len({value["source"] for value in loss}) != 1:
        raise RuntimeError("Capture counter sources changed during the profile.")
    if any(not 0 <= row["drops"] <= row["packets"] for row in loss):
        raise RuntimeError("Inconsistent AF_PACKET capture counters.")
    for before, after in zip(loss, loss[1:]):
        if any(after[key] < before[key] for key in ("packets", "drops")):
            raise RuntimeError("Capture counters reset during the profile.")
        if after["drops"] - before["drops"] > after["packets"] - before["packets"]:
            raise RuntimeError("AF_PACKET interval drops exceed total packets.")
    packets = loss[-1]["packets"] - loss[0]["packets"]
    drops = loss[-1]["drops"] - loss[0]["drops"]
    if packets <= 0:
        raise RuntimeError("No capture-counter progress was recorded.")
    resources = [check_observed(report, "process_resources") for report in reports]
    cpu = [value["cpu_percent"] for value in resources if value["cpu_percent"] is not None]
    rss = [value["rss_percent"] for value in resources]
    if not cpu or not all(math.isfinite(v) for v in cpu + rss):
        raise RuntimeError("Finite CPU and RAM measurements are required.")
    return {
        "health_reports": len(reports), "health_status_counts": counts,
        "capture_counter_source": loss[0]["source"], "capture_packet_delta": packets,
        "capture_drop_delta": drops,
        "interval_capture_drop_percent": round(drops / packets * 100, 6),
        "sampled_cpu_peak_percent_one_core": max(cpu),
        "sampled_rss_peak_percent_host_ram": max(rss),
        "first_rss_percent_host_ram": rss[0], "last_rss_percent_host_ram": rss[-1],
    }


def run_profile(interface, profile, directory, collect):
    mbps, rate, size = profile
    measurements = directory / f"download-{mbps}mbps.txt"
    errors = directory / f"download-{mbps}mbps.stderr"
    argv = [
        "/usr/bin/curl", "--disable", "--silent", "--show-error", "--fail", "--ipv4",
        "--noproxy", "*", "--interface", interface, "--proto", "=https",
        "--connect-timeout", "10", "--max-time", "160", "--limit-rate", str(rate),
        "--range", f"0-{size - 1}", "--max-filesize", str(size),
        "--output", "/dev/null",
        "--write-out", "%{http_code} %{size_download} %{time_total} %{speed_download}\n", URL,
    ]
    print(f"Profile {mbps} Mbps: {size / 1_000_000:g} MB, about 2 minutes...", flush=True)
    with measurements.open("w") as output, errors.open("w") as stderr:
        process = subprocess.Popen(argv, stdout=output, stderr=stderr, start_new_session=True)
        try:
            while process.poll() is None:
                collect(mbps)
                time.sleep(5)
            collect(mbps)
        finally:
            if process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)
    values = measurements.read_text().split()
    if len(values) != 4:
        raise RuntimeError("Incomplete curl measurements: " + errors.read_text()[-1000:])
    return {
        "profile_mbps": mbps, "requested_bytes": size, "limit_bytes_per_second": rate,
        "curl_exit_code": process.returncode, "http_status": int(values[0]),
        "downloaded_bytes": int(values[1]), "seconds": float(values[2]),
        "bytes_per_second": float(values[3]),
        "achieved_mbps": round(float(values[3]) * 8 / 1_000_000, 6),
    }


def observe():
    sys.dont_write_bytecode = True
    sys.path.insert(0, "/usr/lib/meercata/python")
    from meercata.health import HealthService
    from meercata.health_config import load_health_config
    from meercata.paths import MeercataPaths
    paths = MeercataPaths.production()
    config = load_health_config(paths)
    if config.mode != "ids":
        raise RuntimeError("This operating-profile observer requires passive IDS mode.")
    directory = Path(tempfile.mkdtemp(prefix="meercata-ids-download-", dir="/var/tmp"))
    original_identity, original_hashes = sensor_identity(config.systemd_unit), protected_hashes()
    service, samples = HealthService.from_paths(paths), []
    report = {
        "schema_version": 1, "status": "failed", "started_utc": utc(),
        "interface": config.interface, "unit": config.systemd_unit,
        "download_endpoint": URL, "maximum_requested_payload_bytes": sum(p[2] for p in PROFILES),
        "source_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "output_directory": str(directory), "profiles": [],
        "limitations": [
            "Three HTTPS downloads exercise this laptop's current network path and encrypted-traffic capture.",
            "This is a bounded operating profile, not maximum NIC/IDS capacity or plaintext detection coverage.",
            "Internet/server limits can prevent reaching a requested rate.",
            "Packet/drop deltas use Suricata counters and are not independently injected-packet oracles.",
            "Alert-delivery throughput, real notification routing, rotation and extended soak remain separate gates.",
        ],
    }
    try:
        with (directory / "health.jsonl").open("w") as stream:
            def collect(label):
                collect_sample(service, stream, samples, label)
            collect("baseline")
            for profile in PROFILES:
                row = run_profile(config.interface, profile, directory, collect)
                report["profiles"].append(row)
                validate_transfer(row)
                print(f"Profile {profile[0]} Mbps completed at {row['achieved_mbps']:.3f} Mbps.", flush=True)
            print("Collecting final settled health samples...", flush=True)
            for _ in range(4):
                time.sleep(5)
                collect("settle")
        report["summary"] = summarize(samples)
        if report["summary"]["capture_drop_delta"] != 0:
            raise RuntimeError("Capture-drop counters increased during the operating profile.")
        if sensor_identity(config.systemd_unit) != original_identity:
            raise RuntimeError("Sensor identity, restart count or service state changed.")
        if protected_hashes() != original_hashes:
            raise RuntimeError("Controller configuration, Suricata YAML or rules changed.")
        report["status"] = "bounded-download-operating-profile-passed"
    except BaseException as exc:
        report["error"] = f"{type(exc).__name__}: {str(exc)[:1600]}"
        report["health_status_counts"] = dict(Counter(row["health"]["status"] for row in samples))
    finally:
        report["finished_utc"] = utc()
        report["sensor_before"] = original_identity
        try:
            report["sensor_after"] = sensor_identity(config.systemd_unit)
            report["protected_files_unchanged"] = protected_hashes() == original_hashes
        except Exception as exc:
            report["followup_error"] = type(exc).__name__
            report["status"] = "failed"
        (directory / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    return report


def interrupted(signum, frame):
    raise KeyboardInterrupt(f"signal {signum}")


def main(argv=None):
    argparse.ArgumentParser(description=__doc__).parse_args(argv)
    if os.geteuid() != 0:
        print(json.dumps({"status": "refused", "error": "Run from your root terminal for installed health access."}))
        return 1
    signal.signal(signal.SIGTERM, interrupted)
    try:
        report = observe()
        print(json.dumps(report, indent=2, sort_keys=True))
        return 0 if report["status"] == "bounded-download-operating-profile-passed" else 1
    except Exception as exc:
        print(json.dumps({"status": "refused", "error": f"{type(exc).__name__}: {str(exc)[:1600]}"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
