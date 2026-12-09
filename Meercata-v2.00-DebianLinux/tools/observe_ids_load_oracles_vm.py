"""Read-only confirmation that load oracles appear before sensor shutdown."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import socket
import sys
import time

try:
    from tools import qualify_ids_load_vm as load
except ModuleNotFoundError:
    import qualify_ids_load_vm as load

CONFIRMATION = "OBSERVE DISPOSABLE MEERCATA DEBIAN 13 LIVE IDS LOAD ORACLES"


def replay_processes():
    found = {}
    for entry in Path("/proc").iterdir():
        if not entry.name.isdigit():
            continue
        try:
            args = (entry / "cmdline").read_bytes().split(b"\0")
            if args[0] == b"/usr/bin/tcpreplay":
                found[int(entry.name)] = Path(os.fsdecode(next(item for item in reversed(args) if item))).stem
        except (OSError, ValueError, StopIteration):
            pass
    return found


def expected_counts(blocks):
    return {str(sid): blocks for sid in load.packets.ORACLE_SIDS}


def observe(timeout=1200):
    assert socket.gethostname() == "meercata-ids-load-vm"
    expected = {name: expected_counts(blocks) for name, _, blocks in load.PROFILES}
    starts, pending, proofs = {}, {}, {}
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        service = load.support.service(load.SENSOR)
        sensor_pid = int(service["MainPID"])
        if sensor_pid and service["ActiveState"] == "active" and sensor_pid not in starts:
            starts[sensor_pid] = load.EVE.stat().st_size if load.EVE.exists() else 0
        replays = replay_processes()
        for pid, name in replays.items():
            if name in expected and name not in pending and name not in proofs:
                assert sensor_pid in starts
                pending[name] = {"replay_pid": pid, "sensor_pid": sensor_pid, "start": starts[sensor_pid]}
        for name, state in list(pending.items()):
            if state["replay_pid"] in replays:
                continue
            if sensor_pid != state["sensor_pid"] or service["ActiveState"] != "active":
                raise RuntimeError(name + " ended without observed live oracle completion")
            counts = Counter()
            end = load.EVE.stat().st_size
            for _, event in load.iter_eve(state["start"], end):
                if event.get("event_type") == "alert":
                    counts[str(event["alert"]["signature_id"])] += 1
            primary = {sid: counts[sid] for sid in expected[name]}
            if primary == expected[name]:
                proofs[name] = {"profile": name, "sensor_pid": sensor_pid, "sensor_active": True,
                                "before_shutdown": True, "primary_alert_counts": primary,
                                "eve_start_offset": state["start"], "eve_end_offset": end,
                                "observed_monotonic_seconds": time.monotonic()}
                del pending[name]
                print("live oracle " + name + " confirmed", file=sys.stderr, flush=True)
        if len(proofs) == len(expected):
            return [proofs[name] for name, _, _ in load.PROFILES]
        time.sleep(.2)
    raise RuntimeError("live oracle observation timed out")


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--image-sha512", required=True)
    parser.add_argument("--package-sha256", required=True)
    args = parser.parse_args(argv)
    try:
        if args.confirmation != CONFIRMATION:
            raise ValueError("invalid disposable live-oracle confirmation")
        platform = load.platform_guard(load.PLATFORM_CONFIRMATION, args.image_sha512)
        if args.package_sha256 != load.PACKAGE_SHA256:
            raise ValueError("unqualified package artifact")
        package = load.support.installed(args.package_sha256)
        proofs = observe()
        print(json.dumps({"schema_version": 1, "status": "live-load-oracles-confirmed",
                          "platform": platform, "package": package, "profiles": proofs,
                          "tool_sha256": {path.name: hashlib.sha256(path.read_bytes()).hexdigest()
                                          for path in (Path(__file__), Path(load.__file__))}}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "status": "failed", "error": f"{type(exc).__name__}: {exc}"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
