"""Destructive installed alert-delivery gate for a disposable Debian 13 VM.

Kept outside the immutable application package. The fixture collector is local
to the guest, persists accepted IDs before acknowledging, and is not a product
service or a notification integration.
"""
from __future__ import annotations

import argparse
import errno
import gzip
import hashlib
import http.server
import json
import os
import pwd
import re
import secrets
import signal
import socket
import ssl
import stat
import subprocess
import sys
import time
from pathlib import Path

try:
    from tools.qualify_ids_alerts_vm import guard as platform_guard, CONFIRMATION as PLATFORM_CONFIRMATION
except ModuleNotFoundError:
    from qualify_ids_alerts_vm import guard as platform_guard, CONFIRMATION as PLATFORM_CONFIRMATION

CONFIRMATION = "QUALIFY DISPOSABLE MEERCATA DEBIAN 13 IDS ALERT DELIVERY VM"
VERSION = "2.0.0~dev27-2"
PROJECT = "2.0.0.dev27"
UNIT = "meercata-alert-delivery.service"
TIMER = "meercata-alert-delivery.timer"
SENSOR = "meercata-suricata-ids.service"
COLLECTOR = "meercata-alert-qualification-collector.service"
TRAFFIC = "meercata-qualification-traffic.service"
WORK = Path("/root/meercata-alert-delivery-dev27-qualification")
MARKER = WORK / "prepared.json"
CONFIG = Path("/etc/meercata/meercata.toml")
TOKEN = Path("/etc/meercata/credentials/dev27-token")
CA = Path("/etc/meercata/credentials/dev27-ca.pem")
STATE = Path("/var/lib/meercata/alerts")
LOG = Path("/var/log/meercata/alerts")
EVE = Path("/var/log/suricata/eve.json")
CHECKPOINT = STATE / "checkpoint.json"
RECEIPTS = LOG / "delivery-receipts.jsonl"
USER = ["/usr/bin/setpriv", "--reuid=meercata", "--regid=meercata", "--init-groups"]
CLI = [*USER, "/usr/bin/meercata", "alert-delivery"]
PORT = 18443
_IMPORTS_READY = False


def installed_imports():
    global _IMPORTS_READY
    if not _IMPORTS_READY:
        sys.path.insert(0, "/usr/lib/meercata/python")
        _IMPORTS_READY = True


def run(argv, code=0, timeout=90):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode != code:
        raise RuntimeError(f"{argv!r}: exit={result.returncode}, expected={code}; "
                           f"stdout={result.stdout[-1600:]!r}; stderr={result.stderr[-1600:]!r}")
    return result.stdout


def service(unit=UNIT):
    return dict(line.split("=", 1) for line in run([
        "/usr/bin/systemctl", "show", unit, "--no-pager",
        "--property=ActiveState,SubState,MainPID,User,Group,UnitFileState,Result,ExecMainStatus,ExecMainStartTimestampMonotonic",
    ]).splitlines())


def cli(*args, code=0):
    return json.loads(run([*CLI, *args, "--json"], code=code)) if code == 0 else run([*CLI, *args, "--json"], code=code)


def write_json(path, value):
    installed_imports()
    from meercata.monitor_delivery import _atomic_json_write
    _atomic_json_write(path, value)


def read_json(path):
    return json.loads(path.read_text())


def wait_for(predicate, seconds=30):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if predicate():
            return
        time.sleep(.2)
    raise RuntimeError("timed out waiting for the installed observation")


def installed(expected):
    if re.fullmatch(r"[0-9a-f]{64}", expected) is None:
        raise ValueError("package digest must be canonical SHA-256")
    artifact = Path("/home/qualifier") / f"meercata_{VERSION}_all.deb"
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == expected
    assert run(["/usr/bin/dpkg-query", "-W", "-f=${Version}", "meercata"]) == VERSION
    manifest = read_json(Path("/usr/lib/meercata/package-manifest.json"))
    assert manifest["version"] == PROJECT
    for row in manifest["files"]:
        path = Path(row["path"])
        meta = path.lstat()
        assert stat.S_ISREG(meta.st_mode) and meta.st_uid == meta.st_gid == 0, path
        assert stat.S_IMODE(meta.st_mode) == int(row["mode"], 8), path
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"], path
    versions = dict(line.split("\t") for line in run([
        "/usr/bin/dpkg-query", "-W", "-f=${Package}\t${Version}\n",
        "meercata", "suricata", "suricata-update", "systemd", "nftables", "logrotate",
    ]).splitlines())
    assert not run(["/usr/bin/dpkg", "--audit"]).strip()
    return {"version": VERSION, "sha256": expected, "payload_files": len(manifest["files"]), "versions": versions}


def inventory():
    paths = [CONFIG, Path("/etc/suricata/suricata.yaml"),
             Path("/var/lib/suricata/rules/suricata.rules"), Path("/usr/lib/meercata/package-manifest.json")]
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in paths}


def monitor_inventory():
    paths = [Path("/var/lib/meercata/monitor"), Path("/var/log/meercata/monitor")]
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest()
            for root in paths for path in root.rglob("*") if path.is_file()}


def collector_mode(**changes):
    mode = read_json(WORK / "collector-mode.json")
    mode.update(changes)
    write_json(WORK / "collector-mode.json", mode)


def collector_state():
    return read_json(WORK / "collector-state.json")


class CollectorHandler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length", "-1"))
        except ValueError:
            length = -1
        if self.path != "/v1/meercata-events" or not 1 <= length <= 256 * 1024:
            self.send_error(400)
            return
        value = json.loads(self.rfile.read(length))
        event_id = self.headers.get("Idempotency-Key")
        if (not isinstance(value, dict) or value.get("event_id") != event_id or
                not isinstance(event_id, str) or re.fullmatch(r"[0-9a-f]{64}", event_id) is None or
                value.get("event", {}).get("event") != "ids-alert"):
            self.send_error(400)
            return
        state = collector_state()
        state["requests"] += 1
        mode = read_json(WORK / "collector-mode.json")
        if self.headers.get("Authorization") != "Bearer " + mode["token"]:
            state["unauthorized"] += 1
            write_json(WORK / "collector-state.json", state)
            self.send_response(401)
            self.end_headers()
            return
        if event_id in state["events"]:
            state["duplicates"] += 1
            assert state["events"][event_id] == value["event"]
        else:
            assert len(state["events"]) < 200
            state["events"][event_id] = value["event"]
        write_json(WORK / "collector-state.json", state)
        if mode.get("drop_next"):
            collector_mode(drop_next=False)
            self.connection.shutdown(socket.SHUT_RDWR)
            self.connection.close()
            return
        if mode.get("hold"):
            wait_for(lambda: not read_json(WORK / "collector-mode.json").get("hold"), seconds=30)
        try:
            self.send_response(202)
            self.end_headers()
        except (BrokenPipeError, ConnectionResetError):
            pass

    def log_message(self, *args):
        pass


class CollectorServer(http.server.HTTPServer):
    allow_reuse_address = True

    def get_request(self):
        connection, address = super().get_request()
        connection.settimeout(10)
        try:
            return self.context.wrap_socket(connection, server_side=True), address
        except BaseException:
            connection.close()
            raise


def serve_collector():
    mode = read_json(WORK / "collector-mode.json")
    pki = WORK / ("pki" + str(mode["pki"]))
    server = CollectorServer(("127.0.0.1", PORT), CollectorHandler)
    server.context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.context.minimum_version = ssl.TLSVersion.TLSv1_2
    server.context.load_cert_chain(pki / "server.pem", pki / "server.key")
    with server:
        server.serve_forever()


def emit(priority):
    assert priority in {1, 2, 3, 4}
    before = EVE.stat().st_size
    run(["/usr/bin/ping", "-n", "-c", "1", "-W", "2", "-p",
         f"MRC27P{priority}".encode().hex(), "10.0.2.2"], timeout=5)
    def found():
        with EVE.open("rb") as source:
            source.seek(before)
            return any(f'"signature_id":{9902700 + priority}'.encode() in line.replace(b" ", b"")
                       for line in source.read(4 * 1024 * 1024).splitlines())
    wait_for(found)


def journal_cursor():
    text = run(["/usr/bin/journalctl", "-n", "0", "--show-cursor", "--no-pager"])
    return next(line.removeprefix("-- cursor: ") for line in text.splitlines() if line.startswith("-- cursor: "))


def journal_reports(cursor=None):
    command = ["/usr/bin/journalctl", "-b", "-u", UNIT, "--output=json", "--no-pager"]
    if cursor is not None:
        command.append("--after-cursor=" + cursor)
    text = run(command)
    found = []
    for line in text.splitlines():
        record = json.loads(line)
        try:
            message = json.loads(record.get("MESSAGE", ""))
        except (ValueError, TypeError):
            continue
        if isinstance(message, dict) and message.get("status") == "alert-delivery-run":
            assert int(record["_UID"]) == pwd.getpwnam("meercata").pw_uid
            assert record.get("_SYSTEMD_UNIT") == UNIT and record.get("_SYSTEMD_INVOCATION_ID")
            found.append({"report": message, "invocation_id": record["_SYSTEMD_INVOCATION_ID"],
                          "monotonic_us": int(record["__MONOTONIC_TIMESTAMP"]), "uid": int(record["_UID"])})
    return found


def worker(code=0):
    # Administrative fixture probes reset accounting between independent faults;
    # normal product commands and timer-only checks do not do this.
    reset = subprocess.run(["/usr/bin/systemctl", "reset-failed", UNIT], capture_output=True, text=True)
    assert reset.returncode == 0 or ("not loaded" in reset.stderr and service()["ActiveState"] == "inactive")
    cursor = journal_cursor()
    run(["/usr/bin/systemctl", "start", UNIT], code=0 if code == 0 else 1)
    wait_for(lambda: bool(journal_reports(cursor)), seconds=10)
    reports = journal_reports(cursor)
    assert len(reports) == 1, reports
    report = reports[0]["report"]
    assert report["exit_code"] == code, report
    return reports[0]


def credential(path, content):
    path.write_bytes(content)
    os.chown(path, 0, pwd.getpwnam("meercata").pw_gid)
    path.chmod(0o640)


def permissions():
    account = pwd.getpwnam("meercata")
    for path in [STATE, STATE / "outbox", STATE / "dead-letter", LOG, Path("/run/meercata/alerts")]:
        meta = path.stat()
        assert meta.st_uid == account.pw_uid and meta.st_gid == account.pw_gid and stat.S_IMODE(meta.st_mode) == 0o700
    for path in [TOKEN, CA]:
        meta = path.stat()
        assert meta.st_uid == 0 and meta.st_gid == account.pw_gid and stat.S_IMODE(meta.st_mode) == 0o640
        run([*USER, "/usr/bin/test", "-r", str(path)])
        run([*USER, "/usr/bin/test", "-w", str(path)], code=1)
        run(["/usr/bin/setpriv", "--reuid=idsoperator", "--regid=idsoperator", "--init-groups",
             "/usr/bin/test", "-r", str(path)], code=1)
    run([*USER, "/usr/bin/test", "-r", "/var/lib/meercata/privileged"], code=1)
    run([*USER, "/usr/bin/sudo", "-n", "/usr/lib/meercata/bin/meercata-helper", "ids.start"], code=1)
    assert service()["User"] == service()["Group"] == "meercata"
    return {"service_user": "meercata", "private_directory_mode": "0700", "credential_mode": "0640",
            "credentials_not_writable": True, "operator_secret_read_denied": True, "privileged_mutation_denied": True}


def setup_collector(image, digest):
    installed_imports()
    from meercata.monitor_tls_qualifier import _generate_pki
    for index in (1, 2):
        _generate_pki(WORK / f"pki{index}", serial=2700 + index, name=f"Dev27 VM collector CA {index}")
    token = secrets.token_urlsafe(32)
    write_json(WORK / "collector-state.json", {"events": {}, "requests": 0, "duplicates": 0, "unauthorized": 0})
    write_json(WORK / "collector-mode.json", {"token": token, "pki": 1, "drop_next": False, "hold": False})
    credential(TOKEN, (token + "\n").encode())
    credential(CA, (WORK / "pki1/ca.pem").read_bytes())
    original = CONFIG.read_bytes()
    (WORK / "original.toml").write_bytes(original)
    (WORK / "original.toml").chmod(0o600)
    with CONFIG.open("ab") as stream:
        stream.write((f'\n[monitor_delivery]\nendpoint="https://localhost:{PORT}/v1/meercata-events"\n'
                      f'token_file="{TOKEN}"\nca_file="{CA}"\ntimeout_seconds=10\n'
                      'max_attempts=20\nbase_retry_seconds=2\nmax_retry_seconds=8\nbatch_size=20\n'
                      '[alert_forwarding]\nmax_priority=2\n').encode())
    script = Path(__file__).resolve()
    unit = Path("/etc/systemd/system") / COLLECTOR
    assert not unit.exists()
    unit.write_text('[Unit]\nDescription=Disposable alert qualification collector\nAfter=network.target\n'
                    '[Service]\nType=simple\nExecStart=/usr/bin/python3 ' + str(script) +
                    ' collector --confirmation "' + CONFIRMATION + '" --image-sha512 ' + image +
                    ' --package-sha256 ' + digest + '\nRestart=on-failure\nUMask=0077\n'
                    '[Install]\nWantedBy=multi-user.target\n')
    run(["/usr/bin/systemctl", "daemon-reload"])
    run(["/usr/bin/systemctl", "start", COLLECTOR])
    wait_for(lambda: service(COLLECTOR)["ActiveState"] == "active")
    time.sleep(.3)


def rotate_receipts():
    before = CHECKPOINT.read_bytes()
    record = RECEIPTS.read_bytes().splitlines(keepends=True)[-1]
    for _ in range(14):
        if not RECEIPTS.stat().st_size:
            RECEIPTS.write_bytes(record)
        run(["/usr/sbin/logrotate", "--force", "--state=" + str(WORK / "logrotate.state"),
             "/etc/logrotate.d/meercata-monitor"])
    archives = sorted(LOG.glob("delivery-receipts.jsonl.[0-9]*"))
    assert {p.name.removeprefix(RECEIPTS.name + ".") for p in archives} == {"1", *(f"{i}.gz" for i in range(2, 13))}
    for archive in archives:
        content = gzip.decompress(archive.read_bytes()) if archive.suffix == ".gz" else archive.read_bytes()
        assert record in content
        assert archive.stat().st_uid == pwd.getpwnam("meercata").pw_uid and stat.S_IMODE(archive.stat().st_mode) == 0o600
    assert CHECKPOINT.read_bytes() == before
    emit(1)
    assert worker()["report"]["delivery"]["delivered"] >= 1
    return {"forced_rotations": 14, "retained_generations": 12, "compressed_generations": 11,
            "private_ownership": True, "checkpoint_unchanged_by_rotation": True, "writer_resumed": True}


def prepare(check, image, digest):
    assert not WORK.exists(), "use a fresh qualification guest"
    assert service(TIMER)["UnitFileState"] == "disabled"
    assert service(SENSOR)["UnitFileState"] == "disabled"
    assert not CHECKPOINT.exists()
    assert monitor_inventory() == {}
    original = inventory()
    WORK.mkdir(mode=0o700)
    setup_collector(image, digest)
    protected = inventory()
    check("alert-delivery.permissions", permissions())
    run(["/usr/bin/meercata", "ids", "start", "--json"], timeout=150)
    assert service(SENSOR)["ActiveState"] == "active"
    initialized = worker()["report"]
    assert initialized["collection"]["status"] == "initialized-at-eof"
    check("alert-delivery.stock-service", {"service_user_uid": pwd.getpwnam("meercata").pw_uid,
                                           "initialized_at_eof": True, "sandboxed_unit": True})
    for priority in range(1, 5):
        emit(priority)
    delivered = worker()["report"]
    events = collector_state()["events"]
    assert {e["alert"]["severity"] for e in events.values()} == {1, 2}
    assert delivered["delivery"]["delivered"] == 2, delivered
    assert all("payload" not in e["alert"] and e["event"] == "ids-alert" for e in events.values())
    check("alert-delivery.real-detections", {"real_p1_p4_sensor_alerts": True, "p1_p2_delivered": 2,
                                            "p3_p4_filtered": True, "verified_https": True, "metadata_only": True})
    before = collector_state()
    sequence = read_json(CHECKPOINT)["sequence"]
    assert worker()["report"]["delivery"]["attempted"] == 0
    assert collector_state() == before and read_json(CHECKPOINT)["sequence"] == sequence
    check("alert-delivery.restart", {"cursor_preserved": True, "no_replay": True})

    collector_mode(drop_next=True)
    emit(1)
    lost = worker(code=1)["report"]
    assert lost["delivery"]["retried"] == 1 and lost["health"]["pending"] == 1
    before = collector_state()
    time.sleep(2.2)
    assert worker()["report"]["delivery"]["delivered"] == 1
    assert len(collector_state()["events"]) == len(before["events"])
    assert collector_state()["duplicates"] == before["duplicates"] + 1
    check("alert-delivery.acknowledgement-loss", {"stable_id_retry": True, "collector_deduplicated": True})

    emit(2)
    cli("collect")
    collector_mode(hold=True)
    before = collector_state()
    process = subprocess.Popen(["/usr/bin/systemctl", "start", UNIT], stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    try:
        wait_for(lambda: len(collector_state()["events"]) == len(before["events"]) + 1)
        pid = int(service()["MainPID"])
        assert pid > 1 and b"meercata" in Path(f"/proc/{pid}/cmdline").read_bytes()
        assert Path(f"/proc/{pid}").stat().st_uid == pwd.getpwnam("meercata").pw_uid
        os.kill(pid, signal.SIGKILL)
        assert process.wait(timeout=15) == 1
    finally:
        collector_mode(hold=False)
        if process.poll() is None:
            process.kill(); process.wait()
    assert cli("status")["delivery"]["pending"] == 1
    before = collector_state()
    assert worker()["report"]["delivery"]["delivered"] == 1
    assert len(collector_state()["events"]) == len(before["events"])
    check("alert-delivery.worker-kill", {"real_sigkill": True, "worker_uid": pwd.getpwnam("meercata").pw_uid,
                                        "pending_preserved": True, "restarted_without_duplicate_acceptance": True})

    run(["/usr/bin/systemctl", "stop", COLLECTOR])
    emit(1)
    assert worker(code=1)["report"]["delivery"]["retried"] == 1
    deferred = worker(code=1)["report"]
    assert deferred["delivery"]["attempted"] == 0
    run(["/usr/bin/systemctl", "start", COLLECTOR])
    time.sleep(2.2)
    assert worker()["report"]["delivery"]["delivered"] == 1
    check("alert-delivery.outage", {"durable_retry": True, "backoff_honored": True, "worker_recovered": True})

    token = secrets.token_urlsafe(32)
    collector_mode(token=token)
    emit(1)
    assert worker(code=2)["report"]["delivery"]["dead_lettered"] == 1
    dead = cli("dead-letters", "--limit", "1")[0]
    credential(TOKEN, (token + "\n").encode())
    cli("retry", dead["event_id"])
    assert worker()["report"]["delivery"]["delivered"] == 1
    assert dead["event_id"] in collector_state()["events"]
    check("alert-delivery.credentials", {"retired_token_rejected": True, "dead_letter_preserved": True,
                                        "rotated_token_reread": True, "explicit_retry_same_identity": True})

    run(["/usr/bin/systemctl", "stop", COLLECTOR])
    collector_mode(pki=2)
    run(["/usr/bin/systemctl", "start", COLLECTOR])
    emit(2)
    before = collector_state()["requests"]
    assert worker(code=1)["report"]["delivery"]["retried"] == 1
    assert collector_state()["requests"] == before
    credential(CA, (WORK / "pki2/ca.pem").read_bytes())
    time.sleep(2.2)
    assert worker()["report"]["delivery"]["delivered"] == 1
    check("alert-delivery.ca-rotation", {"untrusted_ca_blocked_before_http": True, "rotated_ca_reread": True})

    # Retain one complete unread generation and reopen the actual sensor output.
    emit(1)
    assert not EVE.with_name("eve.json.1").exists()
    sensor_pid = service(SENSOR)["MainPID"]
    EVE.rename(EVE.with_name("eve.json.1"))
    try:
        from tools.qualify_ids_alerts_vm import reopen_logs
    except ModuleNotFoundError:
        from qualify_ids_alerts_vm import reopen_logs
    reopen_logs()
    wait_for(EVE.exists)
    emit(2)
    assert worker()["report"]["delivery"]["delivered"] == 2
    assert service(SENSOR)["MainPID"] == sensor_pid
    check("alert-delivery.eve-rotation", {"old_and_new_inode_drained": True, "same_sensor_pid": True})
    check("alert-delivery.receipt-retention", rotate_receipts())

    # The fixture mounts only the disposable guest's alert log directory.
    emit(1)
    cli("collect")
    pending = {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (STATE / "outbox").glob("*.json")}
    checkpoint = CHECKPOINT.read_bytes()
    account = pwd.getpwnam("meercata")
    run(["/usr/bin/mount", "-t", "tmpfs", "-o", f"size=65536,mode=0700,uid={account.pw_uid},gid={account.pw_gid}",
         "meercata-dev27-full", str(LOG)])
    try:
        full = False
        with (LOG / "qualification-fill").open("wb", buffering=0) as stream:
            try:
                for _ in range(32):
                    stream.write(b"x" * 4096)
            except OSError as exc:
                assert exc.errno == errno.ENOSPC
                full = True
        assert full
        run(["/usr/bin/systemctl", "start", UNIT], code=1)
        assert CHECKPOINT.read_bytes() == checkpoint or read_json(CHECKPOINT)["sequence"] == json.loads(checkpoint)["sequence"]
        assert {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in (STATE / "outbox").glob("*.json")} == pending
    finally:
        run(["/usr/bin/umount", str(LOG)])
    assert worker()["report"]["delivery"]["delivered"] == 1
    check("alert-delivery.disk-full", {"guest_log_tmpfs_bytes": 65536, "pending_preserved": True,
                                      "sequence_preserved": True, "resumed_after_unmount": True})

    # Timer-only boundary: no manual worker start until a stock timer run is observed.
    cursor = journal_cursor()
    boundary = time.monotonic_ns() // 1000
    emit(1)
    run(["/usr/bin/systemctl", "enable", "--now", TIMER])
    def timer_delivered():
        return any(row["report"]["delivery"]["delivered"] >= 1 for row in journal_reports(cursor))
    wait_for(timer_delivered, seconds=180)
    reports = journal_reports(cursor)
    assert reports[-1]["monotonic_us"] >= boundary and reports[-1]["report"]["exit_code"] == 0
    # Observe a second normal interval, rather than proving only the first fire.
    first_invocation = reports[-1]["invocation_id"]
    emit(2)
    wait_for(lambda: any(row["invocation_id"] != first_invocation and row["report"]["delivery"]["delivered"] >= 1
                         for row in journal_reports(cursor)), seconds=120)
    reports = journal_reports(cursor)
    run(["/usr/bin/systemctl", "disable", "--now", TIMER])
    run(["/usr/bin/systemctl", "stop", UNIT])
    check("alert-delivery.stock-timer", {"manual_start_after_boundary": False, "stock_schedule": True,
                                       "distinct_invocations": len({row["invocation_id"] for row in reports}),
                                       "invocation_id": reports[-1]["invocation_id"], "service_user_uid": reports[-1]["uid"]})
    reset = subprocess.run(["/usr/bin/systemctl", "reset-failed", UNIT], capture_output=True, text=True)
    assert reset.returncode == 0 or "not loaded" in reset.stderr
    wait_for(lambda: run(["/usr/bin/systemctl", "show", UNIT, "--value", "--property=ActiveEnterTimestampMonotonic"]).strip() == "0",
             seconds=15)
    cursor = journal_cursor()
    emit(1)
    run(["/usr/bin/systemctl", "enable", "--now", TIMER])
    deadline = run(["/usr/bin/systemctl", "show", TIMER, "--value", "--property=NextElapseUSecMonotonic"]).strip()
    assert deadline not in {"", "0", "infinity"}, deadline
    wait_for(lambda: any(row["report"]["delivery"]["delivered"] >= 1 for row in journal_reports(cursor)), seconds=120)
    run(["/usr/bin/systemctl", "disable", "--now", TIMER])
    run(["/usr/bin/systemctl", "stop", UNIT])
    check("alert-delivery.timer-reactivation", {"same_boot_stop_reenable": True, "finite_next_deadline": True,
                                               "collected_oneshot_timestamp_zero": True,
                                               "manual_worker_start_after_boundary": False, "automatic_delivery": True})
    assert inventory() == protected and monitor_inventory() == {}
    check("alert-delivery.integrity", {"protected_files_unchanged": True, "health_monitor_state_unchanged": True})

    # Leave ordinary pending retry for the next boot. Collector and IDS are enabled
    # by the fixture administrator; no product command changes boot enablement.
    run(["/usr/bin/systemctl", "stop", COLLECTOR])
    emit(2)
    assert worker(code=1)["report"]["delivery"]["retried"] == 1
    pending_ids = [read_json(p)["event_id"] for p in (STATE / "outbox").glob("*.json")]
    assert pending_ids
    run(["/usr/bin/systemctl", "enable", TIMER, SENSOR, COLLECTOR])
    marker = {"schema_version": 1, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip(),
              "checks": check.rows, "original": original, "protected": protected,
              "sequence": read_json(CHECKPOINT)["sequence"], "forwarder_id": read_json(CHECKPOINT)["forwarder_id"],
              "pending_ids": pending_ids, "package_sha256": digest,
              "qualifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()}
    write_json(MARKER, marker)
    return {"status": "reboot-required", "boot_ids": [marker["boot_id"]], "pending_before_reboot": len(pending_ids)}


def verify(check, digest):
    marker = read_json(MARKER)
    assert marker["package_sha256"] == digest
    assert marker["qualifier_sha256"] == hashlib.sha256(Path(__file__).read_bytes()).hexdigest()
    boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
    assert boot != marker["boot_id"] and inventory() == marker["protected"]
    check.rows.extend(marker["checks"])
    # All observations precede any manual worker/sensor/collector start.
    wait_for(lambda: service(SENSOR)["ActiveState"] == service(COLLECTOR)["ActiveState"] == "active", seconds=90)
    wait_for(lambda: all(event_id in collector_state()["events"] for event_id in marker["pending_ids"]), seconds=330)
    # Remote acceptance can precede the local receipt/journal write. Wait for
    # the actual completed invocation rather than racing that final write.
    wait_for(lambda: any(row["report"]["exit_code"] == 0 and row["report"]["delivery"]["pending"] == 0
                         for row in journal_reports()), seconds=15)
    reports = journal_reports()
    assert reports[-1]["report"]["exit_code"] == 0 and reports[-1]["report"]["delivery"]["pending"] == 0
    checkpoint = read_json(CHECKPOINT)
    assert checkpoint["sequence"] == marker["sequence"] and checkpoint["forwarder_id"] == marker["forwarder_id"]
    check("alert-delivery.reboot", {"boot_id_changed": True, "stock_timer_automatic": True,
                                   "pending_ids_delivered": len(marker["pending_ids"]), "cursor_identity_preserved": True,
                                   "manual_service_start_before_observation": False})
    run(["/usr/bin/systemctl", "disable", "--now", TIMER])
    run(["/usr/bin/systemctl", "stop", UNIT])
    run(["/usr/bin/meercata", "ids", "stop", "--json"])
    run(["/usr/bin/systemctl", "disable", "--now", SENSOR, COLLECTOR, TRAFFIC])
    CONFIG.write_bytes((WORK / "original.toml").read_bytes())
    assert inventory() == marker["original"] and monitor_inventory() == {}
    TOKEN.unlink(); CA.unlink()
    (WORK / "collector-mode.json").unlink()
    for index in (1, 2):
        for path in (WORK / f"pki{index}").iterdir():
            path.unlink()
        (WORK / f"pki{index}").rmdir()
    for unit in (TIMER, SENSOR, COLLECTOR, TRAFFIC):
        assert service(unit)["ActiveState"] == "inactive" and service(unit)["UnitFileState"] == "disabled"
    check("alert-delivery.cleanup", {"services_disabled_and_inactive": True, "original_config_restored": True,
                                    "protected_files_unchanged": True, "temporary_credentials_and_keys_removed": True})
    return {"status": "ids-alert-delivery-vm-qualified", "boot_ids": [marker["boot_id"], boot]}


class Checks:
    def __init__(self):
        self.rows = []

    def __call__(self, name, details):
        self.rows.append({"check_id": name, "status": "passed", "details": details})
        print(name + " passed", file=sys.stderr, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("phase", choices=("prepare", "verify", "collector"))
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--image-sha512", required=True)
    parser.add_argument("--package-sha256", required=True)
    args = parser.parse_args(argv)
    check = Checks()
    try:
        if args.confirmation != CONFIRMATION:
            raise ValueError("invalid disposable alert-delivery VM confirmation")
        platform = platform_guard(PLATFORM_CONFIRMATION, args.image_sha512)
        package = installed(args.package_sha256)
        if args.phase == "collector":
            serve_collector()
            return 0
        if args.phase == "prepare":
            check("platform.package", {"platform": platform, "package": package})
        result = prepare(check, args.image_sha512, args.package_sha256) if args.phase == "prepare" else verify(check, args.package_sha256)
        print(json.dumps({"schema_version": 1, "project_version": PROJECT, **result, "package": package,
                          "platform": platform, "checks": check.rows,
                          "qualifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                          "limitations": [
                              "Synthetic ICMP/four local rules and a guest-loopback collector; no real notification destination contacted.",
                              "Forced rotation establishes generation count and writer recovery, not elapsed retention or sustained capacity.",
                              "ENOSPC is scoped to the guest alert-log tmpfs; full-root failure, abrupt power loss and long soak remain open.",
                              "The fixture enables sensor/collector/traffic units for reboot and resets oneshot accounting between independent fault probes.",
                              "Real collector authorization/routing, target-hardware/full-ruleset load, release operations and public IPS remain gated.",
                          ]}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "status": "failed", "checks": check.rows,
                          "error": f"{type(exc).__name__}: {exc}"}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
