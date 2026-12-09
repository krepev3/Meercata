"""Installed dev26 IDS lifecycle gate; destructive to a disposable Debian VM."""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import json
import os
import pwd
import pty
import select
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

try:
    from tools.qualify_ids_alerts_vm import guard as platform_guard, CONFIRMATION as PLATFORM_CONFIRMATION
except ModuleNotFoundError:
    from qualify_ids_alerts_vm import guard as platform_guard, CONFIRMATION as PLATFORM_CONFIRMATION

CONFIRMATION = "QUALIFY DISPOSABLE MEERCATA DEBIAN 13 IDS LIFECYCLE VM"
UNIT = "meercata-suricata-ids.service"
CLI = ["/usr/bin/setpriv", "--reuid=idsoperator", "--regid=idsoperator", "--init-groups", "/usr/bin/meercata", "ids"]
PRIVATE = Path("/var/lib/meercata/privileged/ids")
MARKER = Path("/root/meercata-ids-dev26-prepared.json")
LOG = Path("/var/log/suricata")
YAML = Path("/etc/suricata/suricata.yaml")
RULES = Path("/var/lib/suricata/rules/suricata.rules")


def run(argv, code=0, timeout=60):
    result = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    if result.returncode != code:
        raise RuntimeError(f"{argv!r}: exit={result.returncode}, expected={code}; {result.stdout[-1500:]!r}; {result.stderr[-1500:]!r}")
    return result.stdout


def op(*arguments, code=0):
    text = run([*CLI, *arguments, "--json"], code=code, timeout=240)
    return json.loads(text) if code == 0 else None


def service(unit=UNIT):
    return dict(line.split("=", 1) for line in run(["/usr/bin/systemctl", "show", unit, "--no-pager",
        "--property=ActiveState,SubState,MainPID,Type,InvocationID,NRestarts,UnitFileState,ActiveEnterTimestampMonotonic"]).splitlines())


def records():
    directory = PRIVATE / "transactions"
    return sorted((json.loads(path.read_text()) for path in directory.glob("*.json")), key=lambda row: row["updated_utc"])


def wait_for(predicate, seconds=30):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        if predicate():
            return
        time.sleep(0.1)
    raise RuntimeError("expected IDS observation did not arrive")


def reset():
    result = subprocess.run(["/usr/bin/systemctl", "reset-failed", UNIT], capture_output=True, text=True)
    if result.returncode:
        # systemd may collect an inactive, disabled unit between probes. Its
        # accounting is already absent; this is not a failed fixture reset.
        assert "not loaded" in result.stderr and service()["ActiveState"] == "inactive", result.stderr


def healthy():
    value = json.loads(run(["/usr/bin/setpriv", "--reuid=meercata", "--regid=meercata", "--init-groups",
                            "/usr/bin/meercata", "health", "--json"]))
    assert value["status"] == "healthy" and value["exit_code"] == 0
    return {"status": "healthy", "checks": len(value["checks"])}


def immutable_files():
    return {str(path): hashlib.sha256(path.read_bytes()).hexdigest() for path in
            (YAML, RULES, Path("/etc/meercata/meercata.toml"), Path("/usr/lib/meercata/package-manifest.json"))}


def menu_check():
    master, slave = pty.openpty()
    process = subprocess.Popen([*CLI[:4], "/usr/bin/meercata", "menu"], stdin=slave, stdout=slave,
                               stderr=slave, start_new_session=True, env={**os.environ, "TERM": "dumb"})
    os.close(slave)
    transcript, cursor = bytearray(), 0

    def receive(token):
        nonlocal cursor
        end = time.monotonic() + 60
        while time.monotonic() < end:
            found = transcript.find(token, cursor)
            if found >= 0:
                cursor = found + len(token)
                return
            if select.select([master], [], [], 0.1)[0]:
                try:
                    transcript.extend(os.read(master, 65536))
                except OSError:
                    break
        raise RuntimeError(f"IDS menu did not reach {token!r}: {bytes(transcript[-1200:])!r}")

    try:
        receive(b"Select option:")
        os.write(master, b"1\n1\n")
        receive(b"-- Managed IDS --")
        before = service()["MainPID"]
        os.write(master, b"3\n")
        receive(b"[y/N]:")
        os.write(master, b"\n")
        receive(b"Cancelled.")
        assert service()["MainPID"] == before
        receive(b"Press Enter to continue")
        os.write(master, b"\n3\n")
        receive(b"[y/N]:")
        os.write(master, b"yes\n")
        receive(b"Command exit code: 0")
        assert service()["MainPID"] == "0"
        receive(b"Press Enter to continue")
        os.write(master, b"\n2\n")
        receive(b"[y/N]:")
        os.write(master, b"yes\n")
        receive(b"Command exit code: 0")
        assert int(service()["MainPID"]) > 1
        receive(b"Press Enter to continue")
        os.write(master, b"\n0\n0\n0\n")
        receive(b"Bye.")
        assert process.wait(timeout=10) == 0
        return {"real_pty": True, "default_no_preserved_sensor": True, "confirmed_stop_start_succeeded": True}
    finally:
        if process.poll() is None:
            process.kill(); process.wait()
        os.close(master)


def installed(expected_sha256):
    artifact = Path("/home/qualifier/meercata_2.0.0~dev26-1_all.deb")
    assert hashlib.sha256(artifact.read_bytes()).hexdigest() == expected_sha256
    assert run(["/usr/bin/dpkg-query", "-W", "-f=${Version}", "meercata"]) == "2.0.0~dev26-1"
    manifest = json.loads(Path("/usr/lib/meercata/package-manifest.json").read_text())
    for row in manifest["files"]:
        path = Path(row["path"])
        metadata = path.lstat()
        assert metadata.st_uid == metadata.st_gid == 0 and stat.S_ISREG(metadata.st_mode)
        assert stat.S_IMODE(metadata.st_mode) == int(row["mode"], 8)
        assert hashlib.sha256(path.read_bytes()).hexdigest() == row["sha256"]
    return {"version": "2.0.0~dev26-1", "sha256": expected_sha256, "verified_payload_files": len(manifest["files"])}


def prepare(check):
    assert not MARKER.exists(), "use a fresh qualification guest"
    original = immutable_files()
    op("stop")
    initial = op("status")
    assert initial["status"] == "stopped" and initial["configured"]
    assert service()["UnitFileState"] == "disabled"
    lock = Path("/run/meercata/controller.lock")
    assert lock.stat().st_uid == 0 and stat.S_IMODE(lock.stat().st_mode) == 0o660
    assert stat.S_IMODE(lock.parent.stat().st_mode) == 0o1770
    check("ids.configuration", {"unit": UNIT, "boot_enablement": "disabled", "operator_uid": pwd.getpwnam("idsoperator").pw_uid,
                                "shared_lock_mode": "0660", "runtime_directory_mode": "1770"})
    for arguments in (["/usr/lib/meercata/bin/meercata-helper", "ids.start", "ssh.service"],
                      ["/usr/bin/systemctl", "start", UNIT]):
        run([*CLI[:4], "/usr/bin/sudo", "-n", *arguments], code=1)
    run(["/usr/bin/setpriv", "--reuid=meercata", "--regid=meercata", "--init-groups", "/usr/bin/sudo", "-n",
         "/usr/lib/meercata/bin/meercata-helper", "ids.start"], code=1)
    run([*CLI[:4], "/usr/bin/rm", str(lock)], code=1)
    check("ids.authorization", {"extra_operands_denied": True, "arbitrary_systemctl_denied": True,
                                "monitor_identity_denied": True, "lock_replacement_denied": True})
    run(["/usr/sbin/nft", "add", "table", "inet", "ids_qualifier_foreign"])
    foreign = run(["/usr/sbin/nft", "-j", "list", "table", "inet", "ids_qualifier_foreign"])
    reset()
    start = op("start")
    assert start["state"] == "COMMITTED" and start["actor"]["uid"] == pwd.getpwnam("idsoperator").pw_uid
    assert start["artefacts"]["verified"]["health"]["status"] == "healthy"
    before = service()
    duplicate = op("start")
    assert duplicate["artefacts"]["applied"]["changed"] is False and service()["MainPID"] == before["MainPID"]
    assert service()["UnitFileState"] == "disabled"
    for priority in range(1, 5):
        run(["/usr/bin/ping", "-n", "-c", "1", "-W", "2", "-p", f"MRC26P{priority}".encode().hex(), "10.0.2.2"])
    time.sleep(1.5)
    events = json.loads(run([*CLI[:4], "/usr/bin/meercata", "alerts", "--json"]))["events"]
    assert {9902601, 9902602, 9902603, 9902604} <= {row["alert"]["signature_id"] for row in events}
    check("ids.operator-start", {"state": "COMMITTED", "actor_uid": start["actor"]["uid"], "health": healthy(),
                                 "duplicate_start_same_pid": True, "real_p1_p4_alerts": True, "boot_enablement_unchanged": True})
    check("ids.menu", menu_check())
    reset()
    before = service()
    pid = int(before["MainPID"])
    assert b"suricata" in Path(f"/proc/{pid}/cmdline").read_bytes()
    os.kill(pid, signal.SIGKILL)
    wait_for(lambda: service()["ActiveState"] == "active" and service()["MainPID"] not in {"0", str(pid)}, seconds=45)
    assert int(service()["NRestarts"]) > int(before["NRestarts"])
    time.sleep(1.5)
    check("ids.engine-crash", {"old_pid": pid, "new_pid": int(service()["MainPID"]), "automatic_restart": True, "health": healthy()})
    stop = op("stop")
    assert stop["state"] == "COMMITTED" and service()["ActiveState"] == "inactive"
    assert op("stop")["artefacts"]["applied"]["changed"] is False
    check("ids.operator-stop", {"state": "COMMITTED", "duplicate_stop_no_mutation": True})
    interface = json.loads(run(["/usr/sbin/ip", "-json", "route", "show", "default"]))[0]["dev"]
    override = Path("/etc/systemd/system/suricata.service.d/99-ids-lifecycle-qualification.conf")
    assert not override.exists()
    override.parent.mkdir(parents=True, exist_ok=True)
    override.write_text('[Service]\nExecStart=\nExecStart=/usr/bin/suricata '
                        f'--af-packet={interface} -c /etc/suricata/suricata.yaml '
                        '-S /var/lib/suricata/rules/suricata.rules --pidfile /run/suricata/suricata.pid '
                        '--init-errors-fatal\nRuntimeDirectory=suricata\nRuntimeDirectoryMode=0750\n')
    try:
        run(["/usr/bin/systemctl", "daemon-reload"])
        run(["/usr/bin/systemctl", "start", "suricata.service"], timeout=120)
        legacy_pid = service("suricata.service")["MainPID"]
        assert int(legacy_pid) > 1
        op("start", code=3)
        assert service("suricata.service")["MainPID"] == legacy_pid and service()["MainPID"] == "0"
    finally:
        run(["/usr/bin/systemctl", "stop", "suricata.service"], timeout=90)
        override.unlink()
        run(["/usr/bin/systemctl", "daemon-reload"])
    check("ids.legacy-conflict", {"existing_sensor_pid_preserved": True, "managed_start_refused": True})
    reset()
    good_rules = RULES.read_bytes()
    try:
        RULES.write_text("this is an invalid Suricata rule\n")
        op("start", code=3)
        assert records()[-1]["state"] == "ROLLED_BACK" and service()["MainPID"] == "0"
    finally:
        RULES.write_bytes(good_rules)
    check("ids.invalid-rules", {"exit_code": 3, "state": "ROLLED_BACK", "sensor_stayed_stopped": True})
    run(["/usr/sbin/nft", "add", "table", "inet", "meercata"])
    try:
        op("start", code=3)
        assert service()["MainPID"] == "0"
        run(["/usr/sbin/nft", "-j", "list", "table", "inet", "meercata"])
    finally:
        run(["/usr/sbin/nft", "delete", "table", "inet", "meercata"])
    check("ids.inline-refusal", {"existing_meercata_table_refused_and_preserved": True})
    mode = stat.S_IMODE(LOG.stat().st_mode)
    try:
        LOG.chmod(0o777)
        op("start", code=3)
        assert service()["MainPID"] == "0" and records()[-1]["state"] == "ROLLED_BACK"
        assert "applied" not in records()[-1]["artefacts"]
    finally:
        LOG.chmod(mode)
    check("ids.unsafe-log-refusal", {"writable_log_directory_refused_before_sensor_start": True})
    reset()
    try:
        LOG.chmod(0o700)
        op("start", code=3)
        last = records()[-1]
        assert last["state"] == "ROLLED_BACK" and last["artefacts"]["rollback"]["running"] is False
        assert service()["MainPID"] == "0" and stat.S_IMODE(LOG.stat().st_mode) == 0o700
    finally:
        LOG.chmod(mode)
    check("ids.health-rollback", {"unreadable_eve_failed_health": True, "prior_stopped_state_restored": True,
                                  "log_permissions_preserved": True})
    reset()
    op("start")
    good_yaml = YAML.read_bytes()
    try:
        YAML.write_text("%YAML not valid\n[[[")
        assert op("stop")["state"] == "COMMITTED" and service()["MainPID"] == "0"
    finally:
        YAML.write_bytes(good_yaml)
    check("ids.stop-invalid-config", {"broken_yaml_did_not_block_stop": True})
    with lock.open("r+b") as held:
        fcntl.flock(held, fcntl.LOCK_EX | fcntl.LOCK_NB)
        count = len(records())
        op("start", code=3)
        assert len(records()) == count and service()["MainPID"] == "0"
    check("ids.lock-contention", {"mutation_refused": True, "no_partial_transaction_created": True})
    reset()
    old_ids = {row["transaction_id"] for row in records()}
    with (Path("/root/ids-crash-stdout")).open("wb") as out, (Path("/root/ids-crash-stderr")).open("wb") as err:
        LOG.chmod(0o700)
        caller = subprocess.Popen([*CLI, "start", "--json"], stdout=out, stderr=err)
        try:
            def applied():
                return any(row["transaction_id"] not in old_ids and row["state"] == "APPLIED" for row in records())
            wait_for(applied)
            interrupted = next(row for row in records() if row["transaction_id"] not in old_ids)
            helper_pid = interrupted["actor"]["pid"]
            command = Path(f"/proc/{helper_pid}/cmdline").read_bytes()
            assert b"meercata-helper" in command and b"ids.start" in command
            os.kill(helper_pid, signal.SIGKILL)
            assert caller.wait(timeout=15) == 3
        finally:
            LOG.chmod(mode)
            if caller.poll() is None:
                caller.kill(); caller.wait()
    op("stop", code=3)
    recovered = op("recover", interrupted["transaction_id"])
    assert recovered["state"] == "ROLLED_BACK" and service()["MainPID"] == "0"
    run([*CLI[:4], "/usr/bin/test", "-r", str(PRIVATE / "transactions" / (interrupted["transaction_id"] + ".json"))], code=1)
    assert op("show", interrupted["transaction_id"])["state"] == "ROLLED_BACK"
    check("ids.controller-crash", {"helper_killed_at_state": "APPLIED", "new_mutation_blocked": True,
                                   "operator_recovery": "ROLLED_BACK", "private_state_direct_read_denied": True})
    forged = json.loads(json.dumps(interrupted))
    forged["artefacts"]["snapshotted"]["running"] = True
    public = Path("/var/lib/meercata/transactions") / (interrupted["transaction_id"] + ".json")
    code = f"from pathlib import Path; p=Path({str(public)!r}); p.parent.mkdir(exist_ok=True); p.write_text({json.dumps(forged)!r})"
    run([*CLI[:4], "/usr/bin/python3", "-c", code])
    try:
        assert op("recover", interrupted["transaction_id"])["state"] == "ROLLED_BACK"
        assert service()["MainPID"] == "0"
        assert json.loads(public.read_text())["state"] == "APPLIED"
    finally:
        public.unlink()
    check("ids.public-state-refusal", {"forged_public_snapshot_ignored": True, "trusted_private_state_unchanged": True})
    reset()
    op("start")
    assert foreign == run(["/usr/sbin/nft", "-j", "list", "table", "inet", "ids_qualifier_foreign"])
    assert immutable_files() == original
    check("ids.integrity", {"protected_files_unchanged": len(original), "foreign_firewall_table_unchanged": True})
    run(["/usr/bin/systemctl", "enable", UNIT])
    return original


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("phase", choices=("prepare", "verify"))
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--image-sha512", required=True)
    parser.add_argument("--package-sha256", required=True)
    args = parser.parse_args(argv)
    checks = []

    def check(name, details):
        checks.append({"check_id": name, "status": "passed", "details": details})
        print("PASS " + name, file=sys.stderr, flush=True)

    try:
        if args.confirmation != CONFIRMATION:
            raise ValueError("IDS lifecycle VM confirmation is invalid")
        platform = platform_guard(PLATFORM_CONFIRMATION, args.image_sha512)
        package = installed(args.package_sha256)
        boot = Path("/proc/sys/kernel/random/boot_id").read_text().strip()
        check("platform.package", {"platform": platform, "package": package})
        if args.phase == "prepare":
            protected = prepare(check)
            marker = {"boot_id": boot, "protected": protected, "checks": checks, "package": package}
            fd = os.open(MARKER, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "w") as out:
                json.dump(marker, out); out.flush(); os.fsync(out.fileno())
            status, boots = "reboot-required", [boot]
        else:
            marker = json.loads(MARKER.read_text())
            assert marker["boot_id"] != boot and marker["package"] == package and marker["protected"] == immutable_files()
            checks = marker["checks"]
            assert service()["UnitFileState"] == "enabled"
            assert service()["ActiveState"] == "active" and service()["Type"] == "notify"
            assert int(service()["ActiveEnterTimestampMonotonic"]) < time.monotonic() * 1_000_000
            before = service()["MainPID"]
            assert op("status")["status"] == "running"
            assert op("start")["artefacts"]["applied"]["changed"] is False
            assert service()["MainPID"] == before
            check("ids.reboot", {"boot_id_changed": True, "automatic_ready_pid": int(before), "health": healthy(),
                                 "operator_status_and_idempotent_start": True})
            assert op("stop")["state"] == "COMMITTED"
            assert service()["UnitFileState"] == "enabled", "ordinary stop changed boot enablement"
            run(["/usr/bin/systemctl", "disable", "--now", UNIT])
            tables = json.loads(run(["/usr/sbin/nft", "-j", "list", "tables"]))["nftables"]
            if any(row.get("table", {}).get("family") == "inet" and
                   row.get("table", {}).get("name") == "ids_qualifier_foreign" for row in tables):
                run(["/usr/sbin/nft", "delete", "table", "inet", "ids_qualifier_foreign"])
            assert service()["ActiveState"] == "inactive" and service()["UnitFileState"] == "disabled"
            assert service("meercata-ips.target")["ActiveState"] == "inactive"
            assert marker["protected"] == immutable_files()
            check("cleanup", {"managed_ids_disabled_and_inactive": True, "ips_inactive": True,
                               "fixture_firewall_removed": True, "protected_files_unchanged": True})
            status, boots = "ids-lifecycle-vm-qualified", [marker["boot_id"], boot]
        print(json.dumps({"schema_version": 1, "status": status, "project_version": "2.0.0.dev26",
                          "package": package, "platform": platform, "boot_ids": boots, "checks": checks,
                          "qualifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                          "limitations": ["Synthetic ICMP/four local rules only; target hardware capacity, full ruleset and soak remain open.",
                                          "Independent fault cases reset service start accounting as fixture administration; the public IDS API never resets start limits.",
                                          "The fixture administrator enables the unit only for the reboot test; ordinary start/stop preserve boot enablement.",
                                          "External collector notifications, public IPS activation, live rule promotion and release rollout were not qualified."]}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "status": "failed", "checks": checks,
                          "error": f"{type(exc).__name__}: {exc}"}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
