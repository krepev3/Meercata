"""Qualify the immutable dev25-3 package in a pre-provisioned disposable VM.

This repository tool is deliberately separate from the installed package being
tested. It runs real ICMP probes, rotates/truncates the guest EVE log, and
restarts the guest's Suricata service. It must never run on a production host.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import pty
import select
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time
from contextlib import ExitStack
from pathlib import Path

CONFIRMATION = "QUALIFY DISPOSABLE MEERCATA DEBIAN 13 IDS ALERT VM"
IMAGE_SHA512 = "37cb32b320820417eb04b335afcf489bfb4cecce4a957190d09cb2bffbe02b56a1cadd62d78c6ead92aa7839d5ea65e4260f994bbb4b54490df59fdf11ee1d97"
PACKAGE_SHA256 = "ca10f943dfdf41eec6796817721e71ebbfbcbad601ff25a5085b4cd799d30611"
PACKAGE_VERSION = "2.0.0~dev25-3"
EVE = Path("/var/log/suricata/eve.json")
CONTROLLER = Path("/etc/meercata/meercata.toml")
MARKER = Path("/var/lib/meercata/qualification/ids-alerts-rev3-v1.json")
USER = ["/usr/bin/setpriv", "--reuid=meercata", "--regid=meercata", "--init-groups"]
CLI = [*USER, "/usr/bin/meercata"]
SIDS = {9902500 + priority for priority in range(1, 5)}
PROTECTED = [CONTROLLER, Path("/etc/suricata/suricata.yaml"),
             Path("/var/lib/suricata/rules/suricata.rules"),
             Path("/usr/lib/meercata/package-manifest.json")]
MONITOR_ROOTS = (Path("/var/lib/meercata/monitor"), Path("/var/log/meercata/monitor"),
                 Path("/run/meercata/monitor"))


def run(argv: list[str], *, timeout: int = 30, code: int = 0) -> str:
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode != code:
        raise RuntimeError(f"{argv!r}: exit {result.returncode}, expected {code}; "
                           f"stdout={result.stdout[-2000:]!r}; stderr={result.stderr[-2000:]!r}")
    return result.stdout


def guard(confirmation: str, image_sha512: str) -> dict:
    if confirmation != CONFIRMATION or image_sha512 != IMAGE_SHA512:
        raise ValueError("disposable VM confirmation or image identity is invalid")
    if os.geteuid() != 0 or os.getegid() != 0:
        raise ValueError("qualification requires effective root")
    release = platform.freedesktop_os_release()
    if release.get("ID") != "debian" or release.get("VERSION_ID") != "13":
        raise ValueError("qualification requires Debian 13")
    if platform.machine() != "x86_64" or Path("/proc/1/comm").read_text().strip() != "systemd":
        raise ValueError("qualification requires x86-64 and systemd PID 1")
    virtualization = run(["/usr/bin/systemd-detect-virt", "--vm"]).strip()
    if virtualization not in {"kvm", "qemu"}:
        raise ValueError("qualification requires a disposable KVM/QEMU guest")
    return {"os_id": "debian", "version_id": "13", "virtualization": virtualization,
            "architecture": platform.machine(), "kernel": platform.release(),
            "python": platform.python_version(), "pid1": "systemd",
            "cloud_image_sha512": image_sha512}


def fingerprints() -> dict:
    return {str(path): {"sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
                        "mode": f"{stat.S_IMODE(path.stat().st_mode):04o}"}
            for path in PROTECTED}


def monitor_inventory() -> dict:
    entries = {}
    for root in MONITOR_ROOTS:
        for path in root.rglob("*"):
            metadata = path.lstat()
            entries[str(path)] = {"mode": metadata.st_mode, "uid": metadata.st_uid,
                                  "gid": metadata.st_gid,
                                  "sha256": hashlib.sha256(path.read_bytes()).hexdigest()
                                  if stat.S_ISREG(metadata.st_mode) else None}
    return entries


def integrity() -> dict:
    manifest = json.loads(PROTECTED[-1].read_text())
    for item in manifest["files"]:
        path = Path(item["path"])
        metadata = path.lstat()
        assert stat.S_ISREG(metadata.st_mode) and metadata.st_uid == metadata.st_gid == 0, path
        assert stat.S_IMODE(metadata.st_mode) == int(item["mode"], 8), path
        assert hashlib.sha256(path.read_bytes()).hexdigest() == item["sha256"], path
    versions = dict(line.split("\t") for line in run([
        "/usr/bin/dpkg-query", "--show", "--showformat=${Package}\t${Version}\n",
        "meercata", "suricata", "suricata-update", "systemd", "nftables",
    ]).splitlines())
    assert versions["meercata"] == PACKAGE_VERSION, versions
    assert versions["suricata"] == "1:8.0.8-1~bpo13+2", versions
    assert versions["suricata-update"] == "1.3.8-1~bpo13+1", versions
    assert not run(["/usr/bin/dpkg", "--audit"]).strip()
    artifact = Path("/home/qualifier/meercata_2.0.0~dev25-3_all.deb")
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == PACKAGE_SHA256
    return {"versions": versions, "root_owned_payload_files_verified": len(manifest["files"]),
            "artifact_sha256": PACKAGE_SHA256}


def wait_for(predicate, *, seconds: int = 15) -> None:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError("timed out waiting for the expected live observation")


def properties() -> dict:
    return dict(line.split("=", 1) for line in run([
        "/usr/bin/systemctl", "show", "suricata.service", "--no-pager",
        "--property=ActiveState,SubState,Type,MainPID,Result,NRestarts",
    ]).splitlines())


def ready() -> dict:
    value = properties()
    assert value["ActiveState"] == "active" and value["SubState"] == "running", value
    assert value["Type"] == "notify" and value["Result"] == "success", value
    assert int(value["MainPID"]) > 1, value
    return value


def emit(priority: int, gateway: str) -> None:
    # The guarded fixture routes these echo requests only to QEMU's gateway.
    assert gateway == "10.0.2.2" and priority in (1, 2, 3, 4)
    run(["/usr/bin/ping", "-n", "-c", "1", "-W", "2", "-p",
         f"MRC3P{priority}".encode().hex(), gateway], timeout=5)


def history(*arguments: str) -> dict:
    value = json.loads(run([*CLI, "alerts", "--json", *arguments]))
    import jsonschema
    schema = json.loads(Path("/usr/share/meercata/schemas/alerts-v1.schema.json").read_text())
    jsonschema.validate(value, schema)
    return value


def sids(events: list[dict]) -> set[int]:
    return {event["alert"]["signature_id"] for event in events if event.get("event_type") == "alert"}


class Watch:
    def __init__(self, directory: Path, name: str, *arguments: str) -> None:
        self.output = directory / (name + ".jsonl")
        self.errors = directory / (name + ".stderr")
        self.arguments = arguments
        self.process = None

    def __enter__(self):
        with self.output.open("wb") as out, self.errors.open("wb") as err:
            self.process = subprocess.Popen([*CLI, "alerts", "--watch", "--json", *self.arguments],
                                            stdin=subprocess.DEVNULL, stdout=out, stderr=err,
                                            start_new_session=True)
        try:
            wait_for(lambda: any(event.get("event_type") == "stats" for event in self.events()))
        except BaseException:
            self.__exit__(*sys.exc_info())
            raise
        return self

    def events(self) -> list[dict]:
        data = self.output.read_bytes()
        assert len(data) <= 2 * 1024 * 1024, "unexpectedly large live capture"
        return [json.loads(line) for line in data.split(b"\n")[:-1]]

    def count(self, sid: int) -> int:
        return sum(event.get("alert", {}).get("signature_id") == sid for event in self.events())

    def __exit__(self, kind, value, traceback):
        if self.process.poll() is None:
            os.killpg(self.process.pid, signal.SIGINT)
        try:
            code = self.process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            self.process.kill()
            self.process.wait()
            raise RuntimeError("alert watch did not stop")
        if kind is None:
            assert code == 130 and not self.errors.read_text(), (code, self.errors.read_text())


def reopen_logs() -> None:
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5)
        client.connect("/run/suricata/suricata-command.socket")
        reader = client.makefile("rb")
        for request in ({"version": "0.2"}, {"command": "reopen-log-files"}):
            client.sendall((json.dumps(request) + "\n").encode())
            value = json.loads(reader.readline(65536))
            assert value.get("return") == "OK", value


def menu_check(gateway: str) -> dict:
    master, slave = pty.openpty()
    environment = {**os.environ, "TERM": "xterm"}
    environment.pop("NO_COLOR", None)
    process = subprocess.Popen([*CLI, "menu"], stdin=slave, stdout=slave, stderr=slave,
                               start_new_session=True, env=environment)
    os.close(slave)
    transcript = bytearray()

    def receive(predicate):
        deadline = time.monotonic() + 15
        while time.monotonic() < deadline:
            if predicate(bytes(transcript)):
                return
            if select.select([master], [], [], 0.1)[0]:
                try:
                    transcript.extend(os.read(master, 65536))
                except OSError:
                    break
        raise RuntimeError(f"interactive menu did not reach expected state: {bytes(transcript[-1500:])!r}")

    try:
        receive(lambda data: b"Select option:" in data)
        os.write(master, b"2\n1\n")
        receive(lambda data: b"Waiting for new alerts" in data)
        emit(1, gateway)
        receive(lambda data: b"Meercata IDS rev3 P1" in data)
        assert b"\x1b[1;31m" in transcript
        process.send_signal(signal.SIGINT)
        receive(lambda data: data.count(b"-- Threat Monitoring / health events --") >= 2)
        os.write(master, b"8\n")
        receive(lambda data: b"Press Enter to continue" in data)
        assert b"$ meercata alerts --limit 20" in transcript
        os.write(master, b"\n0\n0\n")
        receive(lambda data: b"Bye." in data)
        assert process.wait(timeout=10) == 0
        return {"real_pty": True, "p1_color_seen": True, "recent_alert_action": "2 -> 8",
                "live_interrupt_returned_to_menu": True, "exit_code": 0}
    finally:
        if process.poll() is None:
            process.kill()
            process.wait()
        os.close(master)


def health(gateway: str) -> dict:
    emit(1, gateway)
    time.sleep(1.5)
    value = json.loads(run([*CLI, "health", "--json"]))
    assert value["status"] == "healthy" and value["mode"] == "ids", value
    return {"status": value["status"], "checks": len(value["checks"]), "exit_code": value["exit_code"]}


def prepare(check, gateway: str) -> dict:
    assert not MARKER.exists(), "a fresh guest is required"
    original = fingerprints()
    original_monitor = monitor_inventory()
    check("ids.readiness", ready())
    check("ids.health.before", health(gateway))
    with tempfile.TemporaryDirectory(prefix="meercata-ids-alerts-", dir="/run") as directory, ExitStack() as stack:
        full = stack.enter_context(Watch(Path(directory), "full"))
        filtered = stack.enter_context(Watch(Path(directory), "p1-p2", "--max-priority", "2"))
        for priority in range(1, 5):
            emit(priority, gateway)
        wait_for(lambda: SIDS <= sids(full.events()))
        wait_for(lambda: {9902501, 9902502} <= sids(filtered.events()))
        assert sids(filtered.events()) == {9902501, 9902502}
        check("alerts.live-json", {"observed_sids": sorted(sids(full.events())),
                                    "filtered_sids": sorted(sids(filtered.events())),
                                    "capture_statistics_seen": True})
        recent = history()
        assert SIDS <= sids(recent["events"])
        assert all(event["in_iface"] == recent["interface"] for event in recent["events"])
        for maximum in range(1, 5):
            selected = history("--max-priority", str(maximum))
            assert sids(selected["events"]) == {9902500 + p for p in range(1, maximum + 1)}
        assert history("--limit", "1", "--max-priority", "2")["events"][-1]["alert"]["severity"] == 2
        check("alerts.history-json", {"schema_validated": True, "priorities": [1, 2, 3, 4],
                                       "filter_before_limit": True, "interface": recent["interface"]})
        inode, pid, before = EVE.stat().st_ino, ready()["MainPID"], full.count(9902502)
        rotated = EVE.with_name("eve.ids-rev3-rotation.json")
        assert not rotated.exists()
        EVE.rename(rotated)
        EVE.touch(mode=0o640)
        os.chown(EVE, 0, rotated.stat().st_gid)
        reopen_logs()
        time.sleep(1.5)
        emit(2, gateway)
        wait_for(lambda: full.count(9902502) > before)
        assert EVE.stat().st_ino != inode and ready()["MainPID"] == pid
        check("alerts.rotation", {"inode_changed": True, "same_sensor_pid": True,
                                   "existing_watch_received_new_alert": True})
        before = full.count(9902503)
        sensor_pid = int(ready()["MainPID"])
        os.kill(sensor_pid, signal.SIGSTOP)
        try:
            with EVE.open("wb"):
                pass
            time.sleep(0.75)
        finally:
            os.kill(sensor_pid, signal.SIGCONT)
        emit(3, gateway)
        wait_for(lambda: full.count(9902503) > before)
        check("alerts.copytruncate", {"same_sensor_pid": True, "writer_pause_seconds": 0.75,
                                       "existing_watch_received_new_alert": True})
        before = full.count(9902504)
        run(["/usr/bin/systemctl", "restart", "suricata.service"], timeout=120)
        new = ready()
        assert new["MainPID"] != str(sensor_pid)
        emit(4, gateway)
        wait_for(lambda: full.count(9902504) > before)
        check("ids.restart", {"old_pid": sensor_pid, "new_pid": int(new["MainPID"]),
                               "readiness": new["Type"], "existing_watch_received_new_alert": True})
    check("alerts.interrupt", {"watch_exit_code": 130, "stderr_empty": True})
    check("alerts.menu", menu_check(gateway))
    mode = stat.S_IMODE(EVE.stat().st_mode)
    try:
        EVE.chmod(0o600)
        run([*CLI, "alerts", "--json"], code=3)
    finally:
        EVE.chmod(mode)
    run([*USER, "/usr/bin/test", "-w", str(CONTROLLER)], code=1)
    run([*USER, "/usr/bin/test", "-w", str(EVE)], code=1)
    check("alerts.permissions", {"service_user_reads": True, "unreadable_log_exit": 3,
                                  "configuration_and_sensor_log_write_denied": True})
    saved = EVE.with_name("eve.ids-rev3-symlink-original.json")
    assert not saved.exists()
    EVE.rename(saved)
    try:
        EVE.symlink_to(saved.name)
        run([*CLI, "alerts", "--json"], code=3)
    finally:
        EVE.unlink(missing_ok=True)
        saved.rename(EVE)
    check("alerts.symlink", {"initial_symlink_to_in_root_log_refused": True, "exit_code": 3})
    check("ids.health.after", health(gateway))
    assert fingerprints() == original
    integrity()
    assert monitor_inventory() == original_monitor, "monitor inventory changed"
    check("alerts.read-only", {"protected_files_unchanged": len(original),
                                "monitor_state_log_and_run_inventory_unchanged": True})
    return original


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "verify"))
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--image-sha512", required=True)
    arguments = parser.parse_args(argv)
    checks = []

    def check(name: str, details: dict):
        checks.append({"check_id": name, "status": "passed", "details": details})
        print(f"PASS {name}", file=sys.stderr, flush=True)

    try:
        details = guard(arguments.confirmation, arguments.image_sha512)
        check("platform.vm", details)
        packages = integrity()
        check("package.integrity", packages)
        gateway = json.loads(run(["/usr/sbin/ip", "-json", "route", "show", "default"]))[0]["gateway"]
        assert gateway == "10.0.2.2", "only QEMU's disposable user-network gateway is permitted"
        boot_id = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        if arguments.phase == "prepare":
            protected = prepare(check, gateway)
            MARKER.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            marker = {"boot_id": boot_id, "protected": protected, "packages": packages, "checks": checks}
            fd = os.open(MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as out:
                json.dump(marker, out, sort_keys=True)
                out.flush()
                os.fsync(out.fileno())
            status = "reboot-required"
            boot_ids = [boot_id]
        else:
            metadata = MARKER.lstat()
            assert stat.S_ISREG(metadata.st_mode) and metadata.st_uid == 0 and stat.S_IMODE(metadata.st_mode) == 0o600
            marker = json.loads(MARKER.read_text())
            assert marker["boot_id"] != boot_id, "guest has not rebooted"
            assert marker["protected"] == fingerprints() and marker["packages"] == packages
            checks = marker["checks"]
            ready()
            for priority in range(1, 5):
                emit(priority, gateway)
            time.sleep(1.5)
            assert SIDS <= sids(history()["events"])
            with tempfile.TemporaryDirectory(prefix="meercata-ids-reboot-", dir="/run") as directory:
                with Watch(Path(directory), "after-reboot") as watch:
                    emit(1, gateway)
                    wait_for(lambda: 9902501 in sids(watch.events()))
            check("ids.reboot", {"boot_id_changed": True, "readiness": "notify",
                                  "history_and_new_watch_received_real_alerts": True,
                                  "health": health(gateway), "protected_files_unchanged": len(PROTECTED)})
            run(["/usr/bin/systemctl", "disable", "--now", "suricata.service"], timeout=90)
            assert properties()["ActiveState"] == "inactive"
            run(["/usr/bin/systemctl", "is-active", "meercata-ips.target"], code=3)
            check("cleanup.services", {"suricata_disabled_and_inactive": True, "ips_target_inactive": True})
            status = "ids-alerts-vm-qualified"
            boot_ids = [marker["boot_id"], boot_id]
        print(json.dumps({"schema_version": 1, "status": status, "project_version": "2.0.0.dev25",
                          "debian_version": PACKAGE_VERSION, "artifact_sha256": PACKAGE_SHA256,
                          "qualifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                          "platform": details, "boot_ids": boot_ids, "checks": checks,
                          "limitations": ["Synthetic local ICMP and four private rules only; no production traffic, full ruleset capacity or 24–72-hour soak.",
                                          "Copytruncate was tested with a controlled 0.75-second writer pause; rapid truncation and regrowth are not qualified.",
                                          "No external collector, operator notification, public IDS/IPS lifecycle activation or live rule promotion was qualified."]}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "status": "failed", "checks": checks,
                          "error": f"{type(exc).__name__}: {exc}"}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
