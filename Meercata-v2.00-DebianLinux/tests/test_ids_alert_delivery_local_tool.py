import hashlib
import http.client
import json
import os
import argparse
import gzip
import shutil
import subprocess
from pathlib import Path
import ssl
from types import SimpleNamespace

import pytest

from meercata.alert_delivery import _notification
from meercata.monitor_tls_qualifier import _generate_pki
from tools import qualify_ids_alert_delivery_local as q


def worker():
    return {"LoadState": "loaded", "ActiveState": "inactive", "User": "meercata",
            "Group": "meercata", "DropInPaths": "", "NeedDaemonReload": "no"}


def timer():
    return {"LoadState": "loaded", "ActiveState": "inactive", "UnitFileState": "disabled",
            "DropInPaths": "", "NeedDaemonReload": "no"}


def test_confirmation_precedes_host_access(monkeypatch, capsys):
    monkeypatch.setattr(q.os, "geteuid", lambda: pytest.fail("host accessed before confirmation"))
    assert q.main(["--confirmation", "wrong"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "refused"


def test_unprivileged_execution_precedes_lock_or_actions(monkeypatch, capsys):
    monkeypatch.setattr(q.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(q, "controller_lock", lambda: pytest.fail("unprivileged lock access"))
    assert q.main(["--confirmation", q.CONFIRMATION]) == 1
    assert "root" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize("version", ["2.0.0~dev28-3", "2.0.0~dev29-2"])
def test_report_records_the_actual_supported_installed_version(tmp_path, monkeypatch, version):
    monkeypatch.setattr(q, "command", lambda *args, **kwargs: version)
    checked_version = q.installed_version()
    sensor = {"MainPID": "42", "InvocationID": "current-capture-epoch",
              "ActiveState": "active", "SubState": "running"}
    monkeypatch.setattr(q, "guard", lambda: ("wlan0", sensor, {}, checked_version))
    monkeypatch.setattr(q, "WORK", tmp_path / "work")
    monkeypatch.setattr(q.pwd, "getpwnam", lambda _: (_ for _ in ()).throw(
        RuntimeError("stop fixture before worker actions")))
    monkeypatch.setattr(q, "cleanup", lambda: {"fixture_cleaned": True})
    report = q.qualify()
    assert report["debian_version"] == version
    assert report["sensor_before"] == sensor
    assert report["status"] == "failed"
    assert "stop fixture" in report["error"]


def test_unreviewed_version_is_refused_before_manifest_or_service_access(monkeypatch):
    monkeypatch.setattr(q.os, "geteuid", lambda: 0)
    calls = []
    monkeypatch.setattr(q, "command", lambda argv: calls.append(argv) or "2.0.0~dev29-3")
    monkeypatch.setattr(q, "Path", lambda _: pytest.fail("version refusal reached installed files"))
    monkeypatch.setattr(q, "properties", lambda _: pytest.fail("version refusal reached services"))
    with pytest.raises(RuntimeError, match="requires one of"):
        q.guard()
    assert len(calls) == 1 and calls[0][0] == "/usr/bin/dpkg-query"


def test_controller_lock_waits_for_a_brief_guard_check_and_releases(tmp_path, monkeypatch):
    lockfile = tmp_path / "controller.lock"
    lockfile.touch()
    monkeypatch.setattr(q, "CONTROLLER_LOCK", lockfile)
    original = q.fcntl.flock
    calls, sleeps = [], []

    def contended(descriptor, operation):
        calls.append(operation)
        if len(calls) <= 2:
            raise BlockingIOError("brief guard check")
        return original(descriptor, operation)

    monkeypatch.setattr(q.fcntl, "flock", contended)
    monkeypatch.setattr(q.time, "sleep", lambda seconds: sleeps.append(seconds))
    with lockfile.open() as competing:
        with q.controller_lock():
            with pytest.raises(BlockingIOError):
                original(competing.fileno(), q.fcntl.LOCK_EX | q.fcntl.LOCK_NB)
        original(competing.fileno(), q.fcntl.LOCK_EX | q.fcntl.LOCK_NB)
    assert sleeps == [0.2, 0.2]


def test_controller_lock_times_out_without_bypassing_an_existing_holder(tmp_path, monkeypatch):
    lockfile = tmp_path / "controller.lock"
    lockfile.write_text("active controller")
    monkeypatch.setattr(q, "CONTROLLER_LOCK", lockfile)
    clock = iter([100, 110])
    monkeypatch.setattr(q.time, "monotonic", lambda: next(clock))
    with lockfile.open() as holder:
        q.fcntl.flock(holder.fileno(), q.fcntl.LOCK_EX | q.fcntl.LOCK_NB)
        with pytest.raises(RuntimeError, match="Controller remains busy"):
            with q.controller_lock():
                pytest.fail("busy lock was bypassed")
    assert lockfile.read_text() == "active controller"


@pytest.mark.parametrize("raw,expected", [
    ("t 0\n", 0),
    ("t 53256475761\n", 53256475761),
    ("t 18446744073709551615\n", 2**64 - 1),
])
def test_timer_reads_raw_unsigned_microseconds(raw, expected, monkeypatch):
    def bus_read(argv, **kwargs):
        assert argv[0] == "/usr/bin/busctl"
        assert argv[-2:] == ["org.freedesktop.systemd1.Timer", "LastTriggerUSecMonotonic"]
        return raw
    monkeypatch.setattr(q, "command", bus_read)
    assert q.timer_trigger_monotonic_us() == expected


@pytest.mark.parametrize("raw", [
    "14h 47min 36.475761s", 's "14h 47min 36.475761s"',
    "t -1", "t 1.5", "t 18446744073709551616", "t 123 unexpected",
])
def test_timer_refuses_formatted_or_invalid_raw_values(raw, monkeypatch):
    monkeypatch.setattr(q, "command", lambda *args, **kwargs: raw)
    with pytest.raises(RuntimeError, match="microseconds"):
        q.timer_trigger_monotonic_us()


def test_scheduled_evidence_ignores_human_formatted_systemctl_timestamp(monkeypatch):
    monkeypatch.setattr(q, "properties", lambda unit: (
        {"ActiveState": "active", "LastTriggerUSecMonotonic": "14h 47min 36.475761s"}
        if unit == q.TIMER else {"ActiveState": "inactive"}))
    monkeypatch.setattr(q, "command", lambda *args, **kwargs: "t 53256475761\n")
    monkeypatch.setattr(q, "journal_reports", lambda _: [
        {"monotonic_us": 53256475760, "invocation_id": "old"},
        {"monotonic_us": 53256475762, "invocation_id": "current"},
    ])
    assert q.verify_scheduled_firing("cursor", 53200000000) == {
        "trigger_monotonic_us": 53256475761, "worker_invocation_id": "current",
    }


def test_scheduled_evidence_still_refuses_a_reused_timer_trigger(monkeypatch):
    monkeypatch.setattr(q, "properties", lambda _: {"ActiveState": "active"})
    monkeypatch.setattr(q, "command", lambda *args, **kwargs: "t 53256475761\n")
    monkeypatch.setattr(q, "journal_reports", lambda _: pytest.fail("stale trigger reached journal"))
    with pytest.raises(RuntimeError, match="new active-timer trigger"):
        q.verify_scheduled_firing("cursor", 53256475761)


def test_scheduled_firing_retains_delivery_and_queue_observations(monkeypatch):
    monkeypatch.setattr(q, "properties", lambda unit: {
        "ActiveState": "active" if unit == q.TIMER else "inactive"})
    monkeypatch.setattr(q, "timer_trigger_monotonic_us", lambda: 123)
    message = {"collection": {"queued": 7, "gap_count": 0},
               "delivery": {"delivered": 7},
               "health": {"pending": 0, "dead_letters": 0}}
    monkeypatch.setattr(q, "journal_reports", lambda _: [
        {"monotonic_us": 124, "invocation_id": "new", "report": message}])
    result = q.verify_scheduled_firing("cursor", 100)
    assert result["queued"] == result["delivered"] == 7
    assert result["pending_after"] == result["dead_letters_after"] == result["source_gap_count"] == 0


@pytest.mark.parametrize("value", ["2", "6", "30"])
def test_extended_timer_count_is_bounded(value):
    assert q.timer_run_count(value) == int(value)


@pytest.mark.parametrize("value", ["0", "1", "31", "-1"])
def test_unbounded_timer_count_is_refused(value):
    with pytest.raises(argparse.ArgumentTypeError):
        q.timer_run_count(value)


@pytest.mark.parametrize("unit,field,value", [
    ("worker", "ActiveState", "active"), ("worker", "User", "root"),
    ("worker", "DropInPaths", "/foreign.conf"), ("worker", "NeedDaemonReload", "yes"),
    ("timer", "UnitFileState", "enabled"), ("timer", "ActiveState", "active"),
    ("timer", "DropInPaths", "/foreign.conf"), ("timer", "NeedDaemonReload", "yes"),
])
def test_live_or_modified_units_are_refused(unit, field, value):
    w, t = worker(), timer()
    (w if unit == "worker" else t)[field] = value
    with pytest.raises(RuntimeError):
        q.validate_units(w, t)


@pytest.fixture
def tls_collector(tmp_path):
    pki = _generate_pki(tmp_path / "pki", serial=9910, name="Local-tool test")
    collector = q.Collector("test-token-000000000000", pki["server_cert"], pki["server_key"],
                            tmp_path / "accepted.json")
    collector.start()
    try:
        yield collector, ssl.create_default_context(cafile=str(pki["ca_cert"]))
    finally:
        collector.stop()


def event():
    raw = {"alert": {"signature_id": q.SID, "severity": 1, "signature": "test",
                     "category": "test", "action": "allowed"},
           "timestamp": "2026-12-10T00:00:00Z", "proto": "TCP",
           "src_ip": "192.0.2.1", "dest_ip": "198.51.100.1",
           "src_port": 12345, "dest_port": 80}
    state = {"sequence": 0, "interface": "wlan0",
             "forwarder_id": "12345678-1234-1234-1234-123456789abc",
             "cursor": {"device": 1, "inode": 2}}
    return _notification(raw, state, 0, b"test\n", 1800000000)


def post(collector, context, item, token=None, event_id=None):
    event_id = event_id or q.digest(json.dumps(
        item, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode())
    connection = http.client.HTTPSConnection(
        "localhost", collector.server.server_address[1], context=context, timeout=5)
    body = json.dumps({"schema_version": 1, "source": "meercata",
                       "event_id": event_id, "event": item})
    try:
        connection.request("POST", "/v1/meercata-events", body, {
            "Authorization": "Bearer " + (token or collector.token), "Idempotency-Key": event_id})
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def test_collector_authentication_durable_acceptance_and_deduplication(tls_collector):
    collector, context = tls_collector
    item = event()
    assert post(collector, context, item, token="wrong") == 401
    assert not collector.destination.exists()
    assert post(collector, context, item) == 202
    accepted = json.loads(collector.destination.read_text())
    assert len(accepted) == 1 and list(accepted.values()) == [item]
    assert post(collector, context, item) == 202
    assert len(json.loads(collector.destination.read_text())) == 1
    assert collector.duplicates == 1
    assert post(collector, context, item, event_id="a" * 64) == 400


def test_collector_refuses_acknowledgement_when_persistence_fails(tls_collector, monkeypatch):
    collector, context = tls_collector
    def fail(*args):
        raise OSError("simulated disk failure")
    monkeypatch.setattr(q, "atomic_json", fail)
    assert post(collector, context, event()) == 500
    assert not collector.destination.exists()


def test_collector_tls_requires_matching_hostname(tls_collector):
    collector, context = tls_collector
    connection = http.client.HTTPSConnection(
        "127.0.0.1", collector.server.server_address[1], context=context, timeout=5)
    try:
        with pytest.raises(ssl.SSLCertVerificationError):
            connection.request("GET", "/")
    finally:
        connection.close()
    assert collector.requests == 0


def recovery_fixture(tmp_path, monkeypatch):
    work, dropin = tmp_path / "work", tmp_path / "unit.d" / "test.conf"
    work.mkdir(mode=0o700)
    dropin.parent.mkdir()
    monkeypatch.setattr(q, "WORK", work)
    monkeypatch.setattr(q, "DROPIN", dropin)
    monkeypatch.setattr(q.os, "geteuid", lambda: 0)
    original_lstat = Path.lstat
    def root_metadata(path, *args, **kwargs):
        meta = original_lstat(path, *args, **kwargs)
        if path in (work, dropin):
            values = list(meta)
            values[4] = 0
            return os.stat_result(values)
        return meta
    monkeypatch.setattr(Path, "lstat", root_metadata)
    sensor = {"ActiveState": "active", "SubState": "running",
              "MainPID": "123", "InvocationID": "fixed"}
    monkeypatch.setattr(q, "properties", lambda unit: (
        worker() if unit == q.UNIT else timer() if unit == q.TIMER else sensor.copy()))
    preserved = {"original": {"sha256": "abc"}}
    monkeypatch.setattr(q, "inventory", lambda: preserved.copy())
    state = {"dropin_sha256": q.digest(q.dropin_text().encode()), "dropin_installed": True,
             "cleanup_complete": False, "sensor_before": sensor, "original_inventory": preserved}
    q.atomic_json(work / "test-state.json", state)
    calls = []
    monkeypatch.setattr(q, "command", lambda argv, **kwargs: calls.append(argv) or "")
    return work, dropin, calls, preserved


def test_cleanup_preserves_foreign_override_before_any_service_command(tmp_path, monkeypatch):
    work, dropin, calls, _ = recovery_fixture(tmp_path, monkeypatch)
    dropin.write_text("foreign contents")
    with pytest.raises(RuntimeError, match="override changed"):
        q.cleanup()
    assert dropin.read_text() == "foreign contents"
    assert calls == []


def test_owned_cleanup_and_retry_are_idempotent(tmp_path, monkeypatch):
    work, dropin, calls, _ = recovery_fixture(tmp_path, monkeypatch)
    dropin.write_text(q.dropin_text())
    dropin.chmod(0o644)
    assert q.cleanup()["sensor_identity_unchanged"]
    assert not dropin.exists()
    assert json.loads((work / "test-state.json").read_text())["cleanup_complete"]
    first_calls = len(calls)
    assert q.cleanup()["timer_disabled_and_inactive"]
    assert len(calls) == first_calls


def test_recovery_finishes_interruption_after_override_removal(tmp_path, monkeypatch):
    work, dropin, calls, _ = recovery_fixture(tmp_path, monkeypatch)
    assert not dropin.exists()
    assert q.cleanup()["runtime_override_removed"]
    assert calls == [["/usr/bin/systemctl", "daemon-reload"]]


def test_cleanup_detects_changed_host_data_and_can_be_retried(tmp_path, monkeypatch):
    work, dropin, calls, original = recovery_fixture(tmp_path, monkeypatch)
    dropin.write_text(q.dropin_text())
    dropin.chmod(0o644)
    monkeypatch.setattr(q, "inventory", lambda: {"foreign": "changed"})
    with pytest.raises(RuntimeError, match="original alert data changed"):
        q.cleanup()
    assert not json.loads((work / "test-state.json").read_text())["dropin_installed"]
    monkeypatch.setattr(q, "inventory", lambda: original.copy())
    assert q.cleanup()["host_configuration_and_alert_data_unchanged"]


def test_recovery_refuses_missing_override_with_active_worker(tmp_path, monkeypatch):
    work, dropin, calls, original = recovery_fixture(tmp_path, monkeypatch)
    monkeypatch.setattr(q, "properties", lambda unit: {**worker(), "ActiveState": "active"})
    with pytest.raises(RuntimeError, match="override is missing"):
        q.cleanup()
    assert calls == []


def test_interrupted_rotation_reopens_only_the_unchanged_sensor(tmp_path, monkeypatch):
    work, dropin, calls, _ = recovery_fixture(tmp_path, monkeypatch)
    marker = work / "test-state.json"
    state = json.loads(marker.read_text())
    state["rotation_intent"] = True
    q.atomic_json(marker, state)
    assert q.cleanup()["sensor_identity_unchanged"]
    assert calls[-1] == [
        "/usr/bin/systemctl", "kill", "--kill-whom=main", "--signal=HUP", "suricata.service"]
    assert json.loads(marker.read_text())["rotation_reopen_recovery_sent"] is True
    count = len(calls)
    assert q.cleanup()["rotation_reopen_recovery_sent"] is True
    assert len(calls) == count


def test_interrupted_rotation_never_signals_a_replaced_sensor(tmp_path, monkeypatch):
    work, dropin, calls, _ = recovery_fixture(tmp_path, monkeypatch)
    marker = work / "test-state.json"
    state = json.loads(marker.read_text())
    state["rotation_intent"] = True
    q.atomic_json(marker, state)
    monkeypatch.setattr(q, "properties", lambda unit: (
        worker() if unit == q.UNIT else timer() if unit == q.TIMER else {
            **state["sensor_before"], "InvocationID": "foreign"}))
    with pytest.raises(RuntimeError, match="Sensor identity"):
        q.cleanup()
    assert not any("kill" in row for row in calls)


def rotation_files(tmp_path, monkeypatch):
    work, logs = tmp_path / "work", tmp_path / "logs"
    work.mkdir()
    logs.mkdir()
    eve = logs / "eve.json"
    eve.write_text("current log\n")
    monkeypatch.setattr(q, "WORK", work)
    monkeypatch.setattr(q, "EVE", eve)
    monkeypatch.setattr(q, "LOGROTATE_STATE", tmp_path / "logrotate.status")
    q.LOGROTATE_STATE.write_text("rotation state\n")
    return work, logs, eve


@pytest.mark.parametrize("change", ["none", "policy", "pid", "pid-mode", "checkpoint", "active-job"])
def test_rotation_guard_checks_policy_pid_and_existing_forwarder_state(tmp_path, monkeypatch, change):
    policy, pid = tmp_path / "policy", tmp_path / "pid"
    policy.write_text("compress\ndelaycompress\n")
    policy.chmod(0o644)
    pid.write_text("123\n")
    pid.chmod(0o600)
    state = tmp_path / "state"
    state.mkdir()
    monkeypatch.setattr(q, "ROTATION_POLICY", policy)
    monkeypatch.setattr(q, "ROTATION_POLICY_SHA256", q.digest(policy.read_bytes()))
    monkeypatch.setattr(q, "SENSOR_PIDFILE", pid)
    monkeypatch.setattr(q, "ORIGINAL_TREES", (state,))
    monkeypatch.setattr(q, "properties", lambda _: {
        "ActiveState": "active" if change == "active-job" else "inactive"})
    original_lstat, original_is_file = Path.lstat, Path.is_file
    def root_metadata(path, *args, **kwargs):
        meta = original_lstat(path, *args, **kwargs)
        if path in (policy, pid):
            values = list(meta)
            values[4] = 0
            return os.stat_result(values)
        return meta
    monkeypatch.setattr(Path, "lstat", root_metadata)
    monkeypatch.setattr(Path, "is_file", lambda p: (
        True if str(p) == "/usr/sbin/logrotate" else original_is_file(p)))
    if change == "policy":
        policy.write_text("compress\n")
    elif change == "pid":
        pid.write_text("456\n")
    elif change == "pid-mode":
        pid.chmod(0o666)
    elif change == "checkpoint":
        (state / "checkpoint.json").write_text("{}")
    sensor = {"MainPID": "123", "PIDFile": str(pid)}
    if change == "none":
        q.rotation_guard(sensor)
    else:
        with pytest.raises(RuntimeError):
            q.rotation_guard(sensor)


@pytest.mark.parametrize("pid", ["0", "1", "-1", "", "not-a-pid"])
def test_rotation_guard_refuses_unsafe_pid_before_policy_reads(pid, monkeypatch):
    monkeypatch.setattr(Path, "lstat", lambda *args, **kwargs: pytest.fail("unsafe PID accessed policy"))
    with pytest.raises(RuntimeError, match="supervised PID"):
        q.rotation_guard({"MainPID": pid})


def test_rotation_backups_preserve_oldest_and_current_archives(tmp_path, monkeypatch):
    work, logs, eve = rotation_files(tmp_path, monkeypatch)
    (logs / "eve.json.1.gz").write_bytes(b"recent archive")
    (logs / "eve.json.14.gz").write_bytes(b"oldest archive")
    (logs / "eve.json.1-custom.backup").write_bytes(b"unrelated historical backup")
    original = {p.name: p.read_bytes() for p in logs.iterdir()}
    result = q.backup_rotation_archives()
    assert result["archives_preserved"] == 2
    assert result["archive_bytes_preserved"] == len(b"recent archiveoldest archive")
    backup = work / "rotation-backup"
    assert (backup / "eve.json.14.gz").read_bytes() == b"oldest archive"
    assert (backup / "logrotate-status-before").read_text() == "rotation state\n"
    assert {p.name: p.read_bytes() for p in logs.iterdir()} == original
    manifest = json.loads((backup / "archive-manifest.json").read_text())
    assert set(manifest) == {"eve.json.1.gz", "eve.json.14.gz"}


def test_rotation_backup_refuses_links_without_touching_source(tmp_path, monkeypatch):
    work, logs, eve = rotation_files(tmp_path, monkeypatch)
    target = tmp_path / "important"
    target.write_text("preserved")
    (logs / "eve.json.14.gz").symlink_to(target)
    with pytest.raises(RuntimeError, match="linked or special"):
        q.backup_rotation_archives()
    assert target.read_text() == "preserved" and eve.read_text() == "current log\n"


def test_rotation_backup_requires_space_before_copying(tmp_path, monkeypatch):
    work, logs, eve = rotation_files(tmp_path, monkeypatch)
    archive = logs / "eve.json.14.gz"
    archive.write_bytes(b"oldest")
    monkeypatch.setattr(q.shutil, "disk_usage", lambda _: SimpleNamespace(free=0))
    with pytest.raises(RuntimeError, match="free space"):
        q.backup_rotation_archives()
    assert archive.read_bytes() == b"oldest"


def test_rotation_backup_detects_a_bad_copy_before_rotation(tmp_path, monkeypatch):
    work, logs, eve = rotation_files(tmp_path, monkeypatch)
    archive = logs / "eve.json.14.gz"
    archive.write_bytes(b"oldest")
    def bad_copy(source, destination):
        destination.write_bytes(b"incomplete")
    monkeypatch.setattr(q.shutil, "copy2", bad_copy)
    with pytest.raises(RuntimeError, match="changed during backup"):
        q.backup_rotation_archives()
    assert archive.read_bytes() == b"oldest"


def test_real_rotation_is_requested_only_after_backup_and_durable_intent(tmp_path, monkeypatch):
    work, logs, eve = rotation_files(tmp_path, monkeypatch)
    sensor = {"MainPID": "123", "InvocationID": "same",
              "ActiveState": "active", "SubState": "running"}
    state = {"sensor_before": sensor}
    monkeypatch.setattr(q, "properties", lambda _: sensor)
    monkeypatch.setattr(q, "rotation_guard", lambda _: None)
    steps = []
    monkeypatch.setattr(q, "backup_rotation_archives",
                        lambda: steps.append("backed-up") or {"archives_preserved": 2})
    original_inode = eve.stat().st_ino
    def rotate(argv, **kwargs):
        assert steps == ["backed-up"]
        assert json.loads((work / "test-state.json").read_text())["rotation_intent"] is True
        assert argv == ["/usr/sbin/logrotate", "--force", str(q.ROTATION_POLICY)]
        eve.rename(logs / "eve.json.1")
        eve.write_text("")
    monkeypatch.setattr(q, "command", rotate)
    result = q.rotate_sensor_logs(state)
    assert result["old_eve_inode"] == original_inode
    assert result["new_eve_inode"] != original_inode
    assert result["previous_inode_retained_uncompressed"] is True
    assert (logs / "eve.json.1").read_text() == "current log\n"


def test_sensor_drift_refuses_rotation_before_backup_or_signal(monkeypatch):
    sensor = {"MainPID": "123", "InvocationID": "same",
              "ActiveState": "active", "SubState": "running"}
    monkeypatch.setattr(q, "properties", lambda _: {**sensor, "InvocationID": "foreign"})
    monkeypatch.setattr(q, "rotation_guard", lambda _: pytest.fail("foreign sensor reached guard"))
    with pytest.raises(RuntimeError, match="identity changed"):
        q.rotate_sensor_logs({"sensor_before": sensor})


def test_real_logrotate_transition_keeps_old_inode_and_backs_up_oldest_generation(
    tmp_path, monkeypatch
):
    binary = shutil.which("logrotate")
    if binary is None:
        pytest.skip("logrotate is unavailable")
    work, logs, eve = rotation_files(tmp_path, monkeypatch)
    for number in range(1, 15):
        (logs / f"eve.json.{number}.gz").write_bytes(gzip.compress(f"archive-{number}".encode()))
    oldest = (logs / "eve.json.14.gz").read_bytes()
    policy = tmp_path / "rotation.conf"
    policy.write_text(
        f"{eve}\n{{\nrotate 14\nmissingok\ncompress\ndelaycompress\ncreate\n"
        "sharedscripts\npostrotate\n/usr/bin/true\nendscript\n}\n")
    policy.chmod(0o600)
    monkeypatch.setattr(q, "ROTATION_POLICY", policy)
    sensor = {"MainPID": "123", "InvocationID": "fixture",
              "ActiveState": "active", "SubState": "running"}
    monkeypatch.setattr(q, "properties", lambda _: sensor)
    monkeypatch.setattr(q, "rotation_guard", lambda _: None)
    def run_private_rotation(argv, **kwargs):
        assert argv == ["/usr/sbin/logrotate", "--force", str(policy)]
        result = subprocess.run(
            [binary, "--force", "--state", str(tmp_path / "backend.state"), str(policy)],
            capture_output=True, text=True, timeout=15)
        assert result.returncode == 0, result.stderr
        return result.stdout
    monkeypatch.setattr(q, "command", run_private_rotation)
    original_inode = eve.stat().st_ino
    result = q.rotate_sensor_logs({"sensor_before": sensor})
    assert result["archives_preserved"] == 14
    assert (work / "rotation-backup" / "eve.json.14.gz").read_bytes() == oldest
    assert (logs / "eve.json.1").stat().st_ino == original_inode
    assert not (logs / "eve.json.1.gz").exists()
    assert gzip.decompress((logs / "eve.json.14.gz").read_bytes()) == b"archive-13"


@pytest.mark.parametrize("uid,invocation,exit_code,valid", [
    ("999", "abcd", 0, True), ("0", "abcd", 0, False),
    ("999", "", 0, False), ("999", "abcd", 2, False),
])
def test_worker_evidence_requires_service_user_invocation_and_success(
    uid, invocation, exit_code, valid, monkeypatch
):
    row = {"MESSAGE": json.dumps({"status": "alert-delivery-run", "exit_code": exit_code}),
           "_UID": uid, "_SYSTEMD_INVOCATION_ID": invocation, "__MONOTONIC_TIMESTAMP": "123"}
    monkeypatch.setattr(q, "command", lambda *args: json.dumps(row))
    monkeypatch.setattr(q.pwd, "getpwnam", lambda _: SimpleNamespace(pw_uid=999))
    if valid:
        assert q.journal_reports("cursor")[0]["invocation_id"] == invocation
    else:
        with pytest.raises(RuntimeError):
            q.journal_reports("cursor")


@pytest.mark.parametrize("severity,rotate,valid", [(1, False, True), (3, False, False), (1, True, False)])
def test_real_canary_matches_new_source_port_and_preserves_log_continuity(
    tmp_path, monkeypatch, severity, rotate, valid
):
    from meercata import eve_viewer
    path = tmp_path / "eve.json"
    path.write_bytes(b"historical\n")
    monkeypatch.setattr(q, "EVE", path)
    monkeypatch.setattr(eve_viewer, "_open_eve", lambda p: p.open("rb"))
    value = {"event_type": "alert", "in_iface": "wlan0", "src_port": 43210,
             "alert": {"signature_id": q.SID, "severity": severity}}
    correct = (json.dumps(value) + "\n").encode()
    def probe(*args, **kwargs):
        if rotate:
            path.rename(tmp_path / "old.json")
            path.touch()
        with path.open("ab") as stream:
            stream.write((json.dumps({**value, "src_port": 12345}) + "\n").encode())
            stream.write(correct)
        return "43210"
    monkeypatch.setattr(q, "command", probe)
    if valid:
        assert q.emit_real_alert("wlan0") == hashlib.sha256(correct).hexdigest()
    else:
        with pytest.raises(RuntimeError):
            q.emit_real_alert("wlan0")
