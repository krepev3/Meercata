"""Real IDS alerts, loopback HTTPS and stock timer using private bind mounts.

The worker sees private configuration, credentials and queue directories.
Host controller settings, the running sensor and original queues stay in place.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import datetime, timezone
import fcntl
import hashlib
import hmac
import http.server
import json
import os
from pathlib import Path
import pwd
import secrets
import shutil
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time
import tomllib

CONFIRMATION = "TEST LOCAL MEERCATA IDS ALERT DELIVERY"
SUPPORTED_VERSIONS = ("2.0.0~dev28-3", "2.0.0~dev29-2")
CONTROLLER_LOCK = Path("/run/meercata/controller.lock")
UNIT = "meercata-alert-delivery.service"
TIMER = "meercata-alert-delivery.timer"
CONFIG = Path("/etc/meercata/meercata.toml")
EVE = Path("/var/log/suricata/eve.json")
RULES = Path("/var/lib/suricata/rules/suricata.rules")
WORK = Path("/var/lib/meercata-local-alert-test")
DROPIN = Path("/run/systemd/system") / (UNIT + ".d") / "90-meercata-local-test.conf"
SID = 2002157
ROTATION_POLICY = Path("/etc/logrotate.d/suricata")
ROTATION_POLICY_SHA256 = "0ccf13a4dd68be6a2c6229b311abbe33e2ce90a2bb54aa611498829a2906cf15"
SENSOR_PIDFILE = Path("/run/suricata/suricata.pid")
LOGROTATE_STATE = Path("/var/lib/logrotate/status")
ORIGINAL_TREES = tuple(Path(p) for p in (
    "/var/lib/meercata/alerts", "/var/log/meercata/alerts", "/run/meercata/alerts"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def file_digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def atomic_bytes(path, data, mode=0o600, gid=None):
    fd, temporary = tempfile.mkstemp(prefix=".local-test-", dir=path.parent)
    try:
        os.fchmod(fd, mode)
        if gid is not None:
            os.fchown(fd, 0, gid)
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def atomic_json(path, value):
    atomic_bytes(path, (json.dumps(value, indent=2, sort_keys=True) + "\n").encode())


def command(argv, timeout=90):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode:
        raise RuntimeError(f"{argv[0]} exited {result.returncode}: "
                           f"{result.stderr[-1200:] or result.stdout[-1200:]}")
    return result.stdout


def properties(unit):
    fields = ("Id,LoadState,ActiveState,SubState,UnitFileState,FragmentPath,DropInPaths,"
              "NeedDaemonReload,User,Group,MainPID,InvocationID,PIDFile")
    return dict(line.split("=", 1) for line in command([
        "/usr/bin/systemctl", "show", unit, "--no-pager", "--property=" + fields
    ]).splitlines() if "=" in line)


def timer_trigger_monotonic_us():
    # systemctl show formats this property as a duration on some versions.
    # The D-Bus property retains its unsigned 64-bit microsecond representation.
    reply = command([
        "/usr/bin/busctl", "get-property", "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1/unit/meercata_2dalert_2ddelivery_2etimer",
        "org.freedesktop.systemd1.Timer", "LastTriggerUSecMonotonic",
    ], timeout=10).split()
    if (len(reply) != 2 or reply[0] != "t"
            or not reply[1].isascii() or not reply[1].isdecimal()):
        raise RuntimeError("Timer D-Bus value is not unsigned 64-bit microseconds.")
    value = int(reply[1])
    if value >= 2**64:
        raise RuntimeError("Timer D-Bus value exceeds unsigned 64-bit microseconds.")
    return value


def verify_scheduled_firing(cursor, previous_trigger):
    timer = properties(TIMER)
    trigger = timer_trigger_monotonic_us()
    if timer.get("ActiveState") != "active" or trigger <= previous_trigger:
        raise RuntimeError("Delivery lacks a new active-timer trigger.")

    def completed():
        worker = properties(UNIT)
        if worker.get("ActiveState") == "failed":
            raise RuntimeError("Scheduled worker failed after collector acknowledgement.")
        if worker.get("ActiveState") != "inactive":
            return None
        return [r for r in journal_reports(cursor) if r["monotonic_us"] >= trigger]

    matching = wait_for(completed, 75, "worker completion and durable journal result")
    observation = matching[-1]
    result = {"trigger_monotonic_us": trigger,
              "worker_invocation_id": observation["invocation_id"]}
    if "report" in observation:
        message = observation["report"]
        result.update({"queued": message["collection"]["queued"],
                       "delivered": message["delivery"]["delivered"],
                       "pending_after": message["health"]["pending"],
                       "dead_letters_after": message["health"]["dead_letters"],
                       "source_gap_count": message["collection"]["gap_count"]})
    return result


def wait_for(predicate, seconds, description):
    deadline, announcement = time.monotonic() + seconds, 0.0
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        if time.monotonic() >= announcement:
            print(f"Waiting: {description}", flush=True)
            announcement = time.monotonic() + 15
        time.sleep(1)
    raise RuntimeError(f"Timed out: {description}")


def installed_imports():
    sys.dont_write_bytecode = True
    sys.path.insert(0, "/usr/lib/meercata/python")


def validate_units(worker, timer):
    if (worker.get("LoadState") != "loaded" or worker.get("ActiveState") != "inactive"
            or worker.get("User") != "meercata" or worker.get("Group") != "meercata"
            or worker.get("DropInPaths") or worker.get("NeedDaemonReload") != "no"):
        raise RuntimeError("Worker must be inactive, intact, and without overrides.")
    if (timer.get("LoadState") != "loaded" or timer.get("ActiveState") != "inactive"
            or timer.get("UnitFileState") != "disabled" or timer.get("DropInPaths")
            or timer.get("NeedDaemonReload") != "no"):
        raise RuntimeError("The stock alert timer must be disabled and inactive.")


def inventory():
    paths = [CONFIG, RULES, Path("/etc/suricata/suricata.yaml")]
    for root in ORIGINAL_TREES:
        paths.append(root)
        paths.extend(sorted(root.rglob("*")))
    result = {}
    for path in paths:
        meta = path.lstat()
        if not (stat.S_ISREG(meta.st_mode) or stat.S_ISDIR(meta.st_mode)):
            raise RuntimeError(f"Unexpected link or special protected path: {path}")
        row = {"mode": stat.S_IMODE(meta.st_mode), "uid": meta.st_uid, "gid": meta.st_gid}
        if stat.S_ISREG(meta.st_mode):
            row["sha256"] = digest(path.read_bytes())
        result[str(path)] = row
    return result


def installed_version():
    version = command(["/usr/bin/dpkg-query", "-W", "-f=${Version}", "meercata"])
    if version not in SUPPORTED_VERSIONS:
        raise RuntimeError(f"This procedure requires one of {SUPPORTED_VERSIONS}; found {version}.")
    return version


def guard():
    if os.geteuid() != 0:
        raise RuntimeError("Run this tool in your root terminal.")
    version = installed_version()
    manifest_path = Path("/usr/lib/meercata/package-manifest.json")
    meta = manifest_path.lstat()
    if not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022:
        raise RuntimeError("Installed manifest is not root-controlled.")
    for row in json.loads(manifest_path.read_text())["files"]:
        path = Path(row["path"])
        meta = path.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or stat.S_IMODE(meta.st_mode) != int(row["mode"], 8)
                or digest(path.read_bytes()) != row["sha256"]):
            raise RuntimeError(f"Installed payload differs from its manifest: {path}")
    validate_units(properties(UNIT), properties(TIMER))
    installed_imports()
    from meercata.health_config import load_health_config
    from meercata.paths import MeercataPaths
    health = load_health_config(MeercataPaths.production())
    if (health.mode != "ids" or health.systemd_unit != "suricata.service"
            or health.eve_path != EVE):
        raise RuntimeError("This procedure requires the existing distribution-service IDS setup.")
    raw = tomllib.loads(CONFIG.read_text())
    if "monitor_delivery" in raw:
        raise RuntimeError("A collector is already configured; preserve its settings.")
    if raw.get("alert_forwarding", {}).get("max_priority", 2) != 2:
        raise RuntimeError("This procedure requires default P1/P2 selection.")
    sensor = properties("suricata.service")
    if sensor.get("ActiveState") != "active" or sensor.get("SubState") != "running":
        raise RuntimeError("Start the IDS and verify its health first.")
    if not any(not line.lstrip().startswith("#")
               and "ET CHAT Skype User-Agent detected" in line and "sid:2002157;" in line
               for line in RULES.read_text().splitlines()):
        raise RuntimeError("The existing harmless Skype User-Agent signature is unavailable.")
    for binary in ("/usr/bin/curl", "/usr/bin/openssl", "/usr/bin/busctl"):
        if not Path(binary).is_file():
            raise RuntimeError(f"Required test utility is unavailable: {binary}")
    if DROPIN.exists() or DROPIN.is_symlink():
        raise RuntimeError("A previous test override exists; use --cleanup first.")
    return health.interface, sensor, inventory(), version


def dropin_text():
    return (
        "[Service]\n"
        f"BindReadOnlyPaths={WORK}/config.toml:/etc/meercata/meercata.toml\n"
        f"BindReadOnlyPaths={WORK}/credentials:/etc/meercata/credentials\n"
        f"BindPaths={WORK}/state:/var/lib/meercata/alerts\n"
        f"BindPaths={WORK}/log:/var/log/meercata/alerts\n"
        f"BindPaths={WORK}/run:/run/meercata/alerts\n"
    )


def rotation_guard(sensor):
    main_pid = sensor.get("MainPID", "")
    if not isinstance(main_pid, str) or not main_pid.isascii() or not main_pid.isdecimal() or int(main_pid) <= 1:
        raise RuntimeError("The current sensor must have a positive supervised PID above 1.")
    meta = ROTATION_POLICY.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o022
            or digest(ROTATION_POLICY.read_bytes()) != ROTATION_POLICY_SHA256):
        raise RuntimeError("Rotation requires the reviewed, root-owned delaycompress policy.")
    if sensor.get("PIDFile") != str(SENSOR_PIDFILE):
        raise RuntimeError("The rotation hook and sensor PID-file paths differ.")
    meta = SENSOR_PIDFILE.lstat()
    if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
            or meta.st_nlink != 1 or meta.st_mode & 0o022
            or meta.st_size > 32 or SENSOR_PIDFILE.read_text().strip() != main_pid):
        raise RuntimeError("The rotation hook PID file does not identify the current sensor.")
    if (ORIGINAL_TREES[0] / "checkpoint.json").exists():
        raise RuntimeError("Preserve the existing host forwarding checkpoint; use its rotation procedure.")
    if properties("logrotate.service").get("ActiveState") not in {"inactive", "failed"}:
        raise RuntimeError("Wait for the system logrotate job to finish.")
    if not Path("/usr/sbin/logrotate").is_file():
        raise RuntimeError("The installed logrotate executable is unavailable.")


def backup_rotation_archives():
    """Preserve every existing generation that the reviewed 14-file policy moves/deletes."""
    backup = WORK / "rotation-backup"
    backup.mkdir(mode=0o700)
    active = sorted(set(EVE.parent.glob("*.log")) | set(EVE.parent.glob("*.json")))
    archives = []
    for path in active:
        if not stat.S_ISREG(path.lstat().st_mode):
            raise RuntimeError("A sensor log path is linked or special; preserve it for inspection.")
        for number in range(1, 15):
            for suffix in (f".{number}", f".{number}.gz"):
                archive = path.with_name(path.name + suffix)
                if archive.exists() or archive.is_symlink():
                    if not stat.S_ISREG(archive.lstat().st_mode):
                        raise RuntimeError("A sensor archive is linked or special; rotation refused.")
                    archives.append(archive)
    total = sum(path.stat().st_size for path in archives)
    if shutil.disk_usage(WORK).free < total + 64 * 1024 * 1024:
        raise RuntimeError("Insufficient free space for archive backups plus reserve.")
    manifest = {}
    for path in archives:
        before = path.stat()
        expected = file_digest(path)
        destination = backup / path.name
        shutil.copy2(path, destination)
        os.chown(destination, before.st_uid, before.st_gid)
        if file_digest(destination) != expected or file_digest(path) != expected:
            raise RuntimeError("An archive changed during backup; no test rotation was requested.")
        manifest[path.name] = {"sha256": expected, "bytes": before.st_size}
    if LOGROTATE_STATE.exists():
        shutil.copy2(LOGROTATE_STATE, backup / "logrotate-status-before")
    atomic_json(backup / "archive-manifest.json", manifest)
    return {"backup_directory": str(backup), "archives_preserved": len(archives),
            "archive_bytes_preserved": total,
            "archive_manifest_sha256": digest((backup / "archive-manifest.json").read_bytes())}


def rotate_sensor_logs(state):
    sensor = properties("suricata.service")
    if any(sensor.get(key) != state["sensor_before"].get(key)
           for key in ("MainPID", "InvocationID", "ActiveState", "SubState")):
        raise RuntimeError("Sensor identity changed before rotation.")
    rotation_guard(sensor)
    result = backup_rotation_archives()
    before = EVE.lstat()
    if not stat.S_ISREG(before.st_mode) or before.st_nlink != 1:
        raise RuntimeError("The live EVE source is linked or special.")
    state["rotation_intent"] = True
    atomic_json(WORK / "test-state.json", state)
    print("Archives backed up. Rotating the existing Suricata logs once...", flush=True)
    command(["/usr/sbin/logrotate", "--force", str(ROTATION_POLICY)], timeout=120)
    previous, current = EVE.with_name(EVE.name + ".1").lstat(), EVE.lstat()
    if (not stat.S_ISREG(previous.st_mode) or not stat.S_ISREG(current.st_mode)
            or (previous.st_dev, previous.st_ino) != (before.st_dev, before.st_ino)
            or (current.st_dev, current.st_ino) == (before.st_dev, before.st_ino)):
        raise RuntimeError("Rotation did not retain the old EVE inode uncompressed as .1.")
    result.update({"old_eve_inode": before.st_ino, "new_eve_inode": current.st_ino,
                   "previous_inode_retained_uncompressed": True,
                   "normal_logrotate_state_updated": True})
    return result


class Collector:
    """Persist authenticated events before acknowledging them."""

    def __init__(self, token, certificate, key, destination):
        self.token, self.destination = token, destination
        self.events = {}
        self.requests = self.duplicates = 0
        self.lock = threading.Lock()
        collector = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                if not hmac.compare_digest(
                    self.headers.get("Authorization", ""), "Bearer " + collector.token
                ):
                    self.send_error(401)
                    return
                try:
                    length = int(self.headers.get("Content-Length", "-1"))
                    if self.path != "/v1/meercata-events" or not 0 < length <= 256 * 1024:
                        raise ValueError()
                    value = json.loads(self.rfile.read(length))
                    event = value["event"]
                    from meercata.alert_delivery import validate_alert_event
                    validate_alert_event(event)
                    event_id = value["event_id"]
                    encoded = json.dumps(event, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
                    if (value.get("schema_version") != 1 or value.get("source") != "meercata"
                            or event_id != self.headers.get("Idempotency-Key")
                            or event_id != digest(encoded.encode())):
                        raise ValueError()
                    with collector.lock:
                        if len(collector.events) >= 2000 and event_id not in collector.events:
                            raise ValueError()
                        if event_id in collector.events and collector.events[event_id] != event:
                            raise ValueError()
                        collector.requests += 1
                        collector.duplicates += int(event_id in collector.events)
                        collector.events[event_id] = event
                        atomic_json(collector.destination, collector.events)
                except (ValueError, KeyError, TypeError):
                    self.send_error(400)
                    return
                except Exception:
                    self.send_error(500)
                    return
                self.send_response(202)
                self.send_header("Content-Length", "0")
                self.end_headers()

            def log_message(self, *args):
                pass

        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.load_cert_chain(certificate, key)

        class Server(http.server.ThreadingHTTPServer):
            daemon_threads = True

            def get_request(self):
                connection, address = super().get_request()
                connection.settimeout(5)
                try:
                    return context.wrap_socket(connection, server_side=True), address
                except BaseException:
                    connection.close()
                    raise

        self.server = Server(("127.0.0.1", 0), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.started = False

    def start(self):
        self.thread.start()
        self.started = True

    def stop(self):
        if self.started:
            self.server.shutdown()
        self.server.server_close()
        if self.started:
            self.thread.join(6)
            if self.thread.is_alive():
                raise RuntimeError("Local collector failed to stop.")

    def contains(self, line_hash):
        with self.lock:
            return any(e["source"]["line_sha256"] == line_hash for e in self.events.values())


def journal_cursor():
    text = command(["/usr/bin/journalctl", "-n", "0", "--show-cursor", "--no-pager"])
    return next(line.removeprefix("-- cursor: ") for line in text.splitlines()
                if line.startswith("-- cursor: "))


def journal_reports(cursor):
    text = command(["/usr/bin/journalctl", "-u", UNIT, "--after-cursor=" + cursor,
                    "--output=json", "--no-pager"])
    result = []
    expected_uid = str(pwd.getpwnam("meercata").pw_uid)
    for line in text.splitlines():
        row = json.loads(line)
        try:
            message = json.loads(row.get("MESSAGE", ""))
        except (ValueError, TypeError):
            continue
        if not isinstance(message, dict) or message.get("status") != "alert-delivery-run":
            continue
        if (row.get("_UID") != expected_uid or not row.get("_SYSTEMD_INVOCATION_ID")
                or message.get("exit_code") != 0):
            raise RuntimeError("Worker journal lacks a successful service-user invocation.")
        result.append({"invocation_id": row["_SYSTEMD_INVOCATION_ID"],
                       "monotonic_us": int(row["__MONOTONIC_TIMESTAMP"]), "report": message})
    return result


def emit_real_alert(interface):
    from meercata.eve_viewer import _open_eve
    with _open_eve(EVE) as source:
        source.seek(0, os.SEEK_END)
        port = command([
            "/usr/bin/curl", "--silent", "--show-error", "--ipv4", "--noproxy", "*",
            "--interface", interface, "--connect-timeout", "10", "--max-time", "15",
            "--user-agent", "Skype Meercata-local-test/" + secrets.token_hex(8),
            "--output", "/dev/null", "--write-out", "%{local_port}", "http://example.com/",
        ], timeout=20).strip()
        if not port.isdigit() or not 1 <= int(port) <= 65535:
            raise RuntimeError("HTTP probe did not provide its source port.")
        scanned = 0

        def observed():
            nonlocal scanned
            if EVE.stat().st_ino != os.fstat(source.fileno()).st_ino:
                raise RuntimeError("EVE rotated during canary observation; retry the test.")
            while scanned < 8 * 1024 * 1024:
                position = source.tell()
                line = source.readline(256 * 1024 + 1)
                if not line or not line.endswith(b"\n"):
                    source.seek(position)
                    return None
                scanned += len(line)
                try:
                    value = json.loads(line)
                except ValueError:
                    continue
                if (isinstance(value, dict) and value.get("event_type") == "alert"
                        and value.get("in_iface") == interface
                        and value.get("src_port") == int(port)
                        and value.get("alert", {}).get("signature_id") == SID):
                    if value["alert"].get("severity") not in (1, 2):
                        raise RuntimeError("Test alert is outside the configured P1/P2 selection.")
                    return digest(line)
            raise RuntimeError("Canary scan exceeded its 8-MiB bound.")

        return wait_for(observed, 35, "real Skype User-Agent alert in Suricata EVE")


@contextmanager
def controller_lock():
    fd = os.open(CONTROLLER_LOCK, os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        # An enabled recovery timer briefly takes this lock every five seconds.
        # Wait for that check to finish without waiting indefinitely for a mutation.
        deadline = time.monotonic() + 10
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("Controller remains busy; retry after its active operation finishes.")
                time.sleep(0.2)
        yield
    finally:
        os.close(fd)


def cleanup():
    if os.geteuid() != 0:
        raise RuntimeError("Cleanup requires root.")
    marker = WORK / "test-state.json"
    meta = WORK.lstat()
    if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o077:
        raise RuntimeError("Test workspace is not root-private.")
    state = json.loads(marker.read_text())
    if state.get("dropin_sha256") != digest(dropin_text().encode()):
        raise RuntimeError("Test recovery identity does not match this tool.")
    if DROPIN.exists() or DROPIN.is_symlink():
        meta = DROPIN.lstat()
        if (not stat.S_ISREG(meta.st_mode) or meta.st_uid != 0
                or meta.st_mode & 0o022 or digest(DROPIN.read_bytes()) != state["dropin_sha256"]):
            raise RuntimeError("Runtime override changed; preserve it for manual inspection.")
        command(["/usr/bin/systemctl", "stop", TIMER])
        command(["/usr/bin/systemctl", "stop", UNIT])
        DROPIN.unlink()
        command(["/usr/bin/systemctl", "daemon-reload"])
        try:
            DROPIN.parent.rmdir()
        except OSError:
            pass
    elif state.get("dropin_installed"):
        if any(properties(unit).get("ActiveState") != "inactive" for unit in (UNIT, TIMER)):
            raise RuntimeError("Owned override is missing while a unit is active; inspect manually.")
        command(["/usr/bin/systemctl", "daemon-reload"])
    state["dropin_installed"] = False
    atomic_json(marker, state)
    validate_units(properties(UNIT), properties(TIMER))
    if inventory() != state["original_inventory"]:
        raise RuntimeError("Host configuration or original alert data changed during the test.")
    sensor = properties("suricata.service")
    for key in ("MainPID", "InvocationID", "ActiveState", "SubState"):
        if sensor.get(key) != state["sensor_before"].get(key):
            raise RuntimeError("Sensor identity/state changed during the observation.")
    if (state.get("rotation_intent") and not state.get("rotation_reopened")
            and not state.get("rotation_reopen_recovery_sent")):
        command(["/usr/bin/systemctl", "kill", "--kill-whom=main", "--signal=HUP",
                 "suricata.service"])
        state["rotation_reopen_recovery_sent"] = True
    state["cleanup_complete"] = True
    atomic_json(marker, state)
    result = {"runtime_override_removed": True, "timer_disabled_and_inactive": True,
              "worker_inactive": True, "host_configuration_and_alert_data_unchanged": True,
              "sensor_identity_unchanged": True}
    if state.get("rotation_reopen_recovery_sent"):
        result["rotation_reopen_recovery_sent"] = True
    return result


def qualify(timer_runs=2, rotate_logs=False):
    interface, sensor, original_inventory, version = guard()
    if rotate_logs:
        rotation_guard(sensor)
    if WORK.exists() or WORK.is_symlink():
        meta = WORK.lstat()
        if not stat.S_ISDIR(meta.st_mode) or meta.st_uid != 0 or meta.st_mode & 0o077:
            raise RuntimeError("Existing workspace is unsafe.")
        if not json.loads((WORK / "test-state.json").read_text()).get("cleanup_complete"):
            raise RuntimeError("An interrupted test exists; run with --cleanup first.")
        WORK.rename(WORK.with_name(WORK.name + "-archive-" + secrets.token_hex(8)))
    WORK.mkdir(mode=0o700)
    state = {"dropin_sha256": digest(dropin_text().encode()), "dropin_installed": False,
             "cleanup_complete": False, "sensor_before": sensor, "original_inventory": original_inventory}
    atomic_json(WORK / "test-state.json", state)
    report = {"schema_version": 1, "status": "failed", "debian_version": version,
              "interface": interface, "signature_id": SID,
              "sensor_before": {key: sensor.get(key) for key in
                                ("MainPID", "InvocationID", "ActiveState", "SubState")},
              "started_utc": datetime.now(timezone.utc).isoformat(),
              "qualifier_sha256": digest(Path(__file__).read_bytes()),
              "timer_runs_requested": timer_runs, "rotation_requested": rotate_logs,
              "limitations": [
                  "Real detections use harmless HTTP requests to example.com with a Skype User-Agent.",
                  "Worker configuration, credentials and queues use private runtime bind mounts.",
                  "Stock timer invocations are observed with real background alerts; this is not maximum throughput.",
                  "The collector is loopback-only; external notification routing and soak remain open.",
              ]}
    collector, cursor = None, None
    try:
        from meercata.monitor_tls_qualifier import _generate_pki
        account = pwd.getpwnam("meercata")
        credentials = WORK / "credentials"
        credentials.mkdir(mode=0o750)
        os.chown(credentials, 0, account.pw_gid)
        for name in ("state", "log", "run"):
            path = WORK / name
            path.mkdir(mode=0o700)
            os.chown(path, account.pw_uid, account.pw_gid)
        pki = _generate_pki(WORK / "pki", serial=2810, name="Local sensor delivery test")
        token = secrets.token_urlsafe(32)
        atomic_bytes(credentials / "local-test-token", (token + "\n").encode(),
                     mode=0o640, gid=account.pw_gid)
        atomic_bytes(credentials / "local-test-ca.pem", pki["ca_cert"].read_bytes(),
                     mode=0o640, gid=account.pw_gid)
        collector = Collector(token, pki["server_cert"], pki["server_key"], WORK / "collector-events.json")
        collector.start()
        port = collector.server.server_address[1]
        fixture = CONFIG.read_bytes() + (
            "\n[monitor_delivery]\n"
            f'endpoint="https://localhost:{port}/v1/meercata-events"\n'
            'token_file="/etc/meercata/credentials/local-test-token"\n'
            'ca_file="/etc/meercata/credentials/local-test-ca.pem"\n'
        ).encode()
        atomic_bytes(WORK / "config.toml", fixture, mode=0o640, gid=account.pw_gid)
        DROPIN.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        atomic_bytes(DROPIN, dropin_text().encode(), mode=0o644)
        state["dropin_installed"] = True
        atomic_json(WORK / "test-state.json", state)
        command(["/usr/bin/systemctl", "daemon-reload"])
        cursor = journal_cursor()
        print("Initializing a private checkpoint through the installed service...", flush=True)
        command(["/usr/bin/systemctl", "start", UNIT])
        checkpoint = json.loads((WORK / "state" / "checkpoint.json").read_text())
        if checkpoint["interface"] != interface or checkpoint["sequence"] != 0:
            raise RuntimeError("Private worker did not initialize at current EOF.")
        canaries = [emit_real_alert(interface)]
        command(["/usr/bin/systemctl", "start", UNIT])
        if not collector.contains(canaries[0]):
            raise RuntimeError("Installed worker did not deliver the real canary.")
        print("Real alert delivered with verified HTTPS. Starting the minute timer...", flush=True)
        command(["/usr/bin/systemctl", "start", TIMER])
        firings, previous_trigger = [], 0
        for index in range(timer_runs):
            if rotate_logs and index == 1:
                command(["/usr/bin/systemctl", "stop", TIMER])
                wait_for(lambda: properties(UNIT).get("ActiveState") == "inactive", 75,
                         "worker to quiesce before rotation")
                before_rotation = emit_real_alert(interface)
                canaries.append(before_rotation)
                report["rotation"] = rotate_sensor_logs(state)
                after_rotation = emit_real_alert(interface)
                canaries.append(after_rotation)
                state["rotation_reopened"] = True
                atomic_json(WORK / "test-state.json", state)
                report["rotation"]["new_eve_real_alert_observed"] = True
                command(["/usr/bin/systemctl", "start", TIMER])
                pending_canaries = (before_rotation, after_rotation)
            else:
                line_hash = emit_real_alert(interface)
                canaries.append(line_hash)
                pending_canaries = (line_hash,)
            wait_for(lambda: all(collector.contains(item) for item in pending_canaries),
                     200 if len(pending_canaries) == 2 else 115,
                     f"scheduled delivery {index + 1}/{timer_runs} (one-minute timer)")
            firing = verify_scheduled_firing(cursor, previous_trigger)
            firings.append(firing)
            previous_trigger = firing["trigger_monotonic_us"]
            print(f"Scheduled delivery {index + 1}/{timer_runs} passed.", flush=True)
        if len({row["worker_invocation_id"] for row in firings}) != timer_runs:
            raise RuntimeError("Timer firings did not have separate worker invocations.")
        command(["/usr/bin/systemctl", "stop", TIMER])
        receipts = [json.loads(line) for line in
                    (WORK / "log" / "delivery-receipts.jsonl").read_text().splitlines()]
        delivered = {row["event_id"] for row in receipts if row["status"] == "delivered"}
        matching_ids = {event_id for event_id, event in collector.events.items()
                        if event["source"]["line_sha256"] in canaries}
        if (len(set(canaries)) != len(canaries) or len(matching_ids) != len(canaries)
                or not matching_ids <= delivered):
            raise RuntimeError("Canary acceptance does not match durable receipts.")
        if list((WORK / "state" / "outbox").glob("*.json")) or list(
            (WORK / "state" / "dead-letter").glob("*.json")
        ):
            raise RuntimeError("Test finished with pending or dead-letter work.")
        checkpoint = json.loads((WORK / "state" / "checkpoint.json").read_text())
        if checkpoint["gap_count"] != 0 or checkpoint["pending"] is not None:
            raise RuntimeError("The worker finished with a source gap or unfinished enqueue.")
        if rotate_logs and checkpoint["cursor"]["inode"] != EVE.stat().st_ino:
            raise RuntimeError("The rotation checkpoint did not advance to the new EVE inode.")
        report.update({"status": ("local-real-alert-rotation-timer-qualified" if rotate_logs
                                 else "local-real-alert-timer-qualified"),
                       "real_canaries_delivered": len(canaries), "scheduled_firings": firings,
                       "source_gap_count": checkpoint["gap_count"],
                       "collector_unique_events": len(collector.events),
                       "collector_duplicate_requests": collector.duplicates,
                       "matching_receipt_ids": sorted(matching_ids),
                       "successful_worker_invocations": len(journal_reports(cursor))})
    except BaseException as exc:
        report["error"] = f"{type(exc).__name__}: {str(exc)[:1500]}"
        if cursor is not None:
            try:
                report["worker_journal"] = command([
                    "/usr/bin/journalctl", "-u", UNIT, "--after-cursor=" + cursor,
                    "-n", "25", "--output=cat", "--no-pager",
                ], timeout=10).splitlines()
            except Exception:
                report["worker_journal_unavailable"] = True
    finally:
        try:
            report["cleanup"] = cleanup()
        except BaseException as exc:
            report["status"] = "cleanup-required"
            report["cleanup_error"] = f"{type(exc).__name__}: {str(exc)[:1500]}"
        if collector is not None:
            try:
                collector.stop()
            except BaseException as exc:
                report["status"] = "cleanup-required"
                report["collector_cleanup_error"] = type(exc).__name__
        report["finished_utc"] = datetime.now(timezone.utc).isoformat()
        atomic_json(WORK / "report.json", report)
    return report


def interrupted(signum, frame):
    raise KeyboardInterrupt(f"signal {signum}")


def timer_run_count(value):
    count = int(value)
    if not 2 <= count <= 30:
        raise argparse.ArgumentTypeError("timer runs must be from 2 to 30")
    return count


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--cleanup", action="store_true", help="Recover an interrupted test.")
    parser.add_argument("--timer-runs", type=timer_run_count, default=2)
    parser.add_argument("--rotate-logs", action="store_true",
                        help="Back up archives, rotate real Suricata logs once, and verify old/new delivery.")
    args = parser.parse_args(argv)
    if args.confirmation != CONFIRMATION:
        print(json.dumps({"status": "refused", "error": "Incorrect confirmation."}))
        return 1
    if os.geteuid() != 0:
        print(json.dumps({"status": "refused", "error": "Run in your root terminal."}))
        return 1
    signal.signal(signal.SIGTERM, interrupted)
    try:
        with controller_lock():
            result = ({"status": "cleanup-complete", "cleanup": cleanup()} if args.cleanup
                      else qualify(timer_runs=args.timer_runs, rotate_logs=args.rotate_logs))
        print(json.dumps(result, indent=2, sort_keys=True))
        return 0 if result["status"] in {
            "cleanup-complete", "local-real-alert-timer-qualified",
            "local-real-alert-rotation-timer-qualified",
        } else 1
    except Exception as exc:
        print(json.dumps({"status": "refused", "error": f"{type(exc).__name__}: {str(exc)[:1500]}"}))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
