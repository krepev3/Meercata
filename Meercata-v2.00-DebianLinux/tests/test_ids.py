import io
import json
from pathlib import Path

import pytest

from meercata.cli import main
from meercata.errors import AuditError, IdsOperationError, LockHeldError, TransactionFailed
from meercata.ids import IdsService
from meercata.ids_engine import IDS_UNIT, IdsEngineLauncher, trusted_hash
from meercata.locking import ControllerLock
from meercata.models import CommandResult, TransactionState
from meercata.paths import MeercataPaths
from meercata import privileged_helper
from meercata.privileged_ids import PrivilegedIdsService


class PowerLoss(BaseException):
    pass


class Backend:
    def __init__(self, active=False):
        self.actions, self.sequence, self.conflict, self.bad_health, self.bad_config = [], 0, False, False, False
        self.runtime = self.value(active)

    def value(self, active):
        self.sequence += 1
        return {"LoadState": "loaded", "ActiveState": "active" if active else "inactive",
                "SubState": "running" if active else "dead", "Type": "notify",
                "MainPID": str(100 + self.sequence) if active else "0",
                "InvocationID": f"{self.sequence:032x}" if active else "",
                "ActiveEnterTimestampMonotonic": str(self.sequence * 10),
                "InactiveEnterTimestampMonotonic": str(self.sequence * 10 + 1)}

    def show(self):
        return dict(self.runtime)

    def change(self, action):
        self.actions.append(action)
        self.runtime = self.value(action == "start")

    def check_conflicts(self, _current):
        if self.conflict:
            raise IdsOperationError("IPS or unmanaged engine active")

    def validate_start(self):
        if self.bad_config:
            raise IdsOperationError("invalid config")
        return {"status": "validated"}

    def health(self):
        if self.bad_health:
            raise IdsOperationError("unhealthy IDS")
        return {"status": "healthy", "checks": 15}


@pytest.fixture
def setup(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    paths.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="eth0"\nservice_unit="meercata-suricata-ids.service"\n')
    paths.suricata_config_dir.mkdir(parents=True)
    paths.suricata_config_file.write_text("%YAML 1.1\n---\n")
    paths.suricata_rules_dir.mkdir(parents=True)
    paths.suricata_log_dir.mkdir(parents=True)
    (paths.suricata_rules_dir / "suricata.rules").write_text('alert icmp any any -> any any (sid:1;)\n')
    return paths


def test_start_stop_idempotent_and_root_store_is_separate(setup):
    backend = Backend()
    service = PrivilegedIdsService(setup, backend=backend, sleeper=lambda _: None)
    for action in (service.start, service.start, service.stop, service.stop):
        result = action()
        assert result["state"] == "COMMITTED"
        assert result["redacted_arguments"] == {"unit": IDS_UNIT}
        assert service.store.get_last_known_good()["transaction_id"] == result["transaction_id"]
    assert backend.actions == ["start", "stop"]
    assert not setup.transactions_dir.exists()
    assert service.store.paths.transactions_dir.is_relative_to(setup.privileged_state_dir)
    assert len(service.transactions()["transactions"]) == 4
    assert service.show(result["transaction_id"]) == result


@pytest.mark.parametrize("failure", ["conflict", "config", "health"])
def test_failed_start_preserves_stopped_baseline(setup, failure):
    backend = Backend()
    setattr(backend, {"conflict": "conflict", "config": "bad_config", "health": "bad_health"}[failure], True)
    service = PrivilegedIdsService(setup, backend=backend, sleeper=lambda _: None)
    with pytest.raises(TransactionFailed):
        service.start()
    assert backend.runtime["ActiveState"] == "inactive"
    assert backend.actions == (["start", "stop"] if failure == "health" else [])
    assert service._records()[0].state == TransactionState.ROLLED_BACK


def test_stop_can_quiesce_invalid_or_missing_yaml_rules(setup):
    backend = Backend(active=True)
    backend.bad_config = True
    setup.suricata_config_file.unlink()
    (setup.suricata_rules_dir / "suricata.rules").unlink()
    assert PrivilegedIdsService(setup, backend=backend).stop()["state"] == "COMMITTED"
    assert backend.actions == ["stop"]


def test_failed_stop_restores_running_baseline(setup):
    backend = Backend(active=True)

    def fail(record):
        if record.state == TransactionState.APPLIED:
            raise RuntimeError("post-stop failure")

    service = PrivilegedIdsService(setup, backend=backend, transition_hook=fail)
    with pytest.raises(TransactionFailed):
        service.stop()
    assert backend.actions == ["stop", "start"]
    assert backend.runtime["ActiveState"] == "active"


@pytest.mark.parametrize("state", [TransactionState.LOCKED, TransactionState.SNAPSHOTTED,
    TransactionState.STAGED, TransactionState.VALIDATED, TransactionState.APPLIED,
    TransactionState.VERIFIED, TransactionState.COMMITTED])
def test_interrupted_transactions_recover_at_each_durable_boundary(setup, state):
    backend = Backend()

    def crash(record):
        if record.state == state:
            raise PowerLoss()

    service = PrivilegedIdsService(setup, backend=backend, transition_hook=crash)
    with pytest.raises(PowerLoss):
        service.start()
    recovery = PrivilegedIdsService(setup, backend=backend)
    record = recovery._records()[0]
    if not record.state.terminal:
        with pytest.raises(IdsOperationError, match="explicit recovery"):
            recovery.stop()
    value = recovery.recover(record.transaction_id)
    assert value["state"] == ("COMMITTED" if state == TransactionState.COMMITTED else "ROLLED_BACK")
    assert backend.runtime["ActiveState"] == ("active" if state == TransactionState.COMMITTED else "inactive")


def test_foreign_runtime_drift_refuses_rollback_and_explicit_retry_accepts_manual_restore(setup):
    backend = Backend()

    def drift(record):
        if record.state == TransactionState.APPLIED:
            backend.runtime = backend.value(True)
            raise RuntimeError("admin replaced runtime")

    service = PrivilegedIdsService(setup, backend=backend, transition_hook=drift)
    with pytest.raises(TransactionFailed) as error:
        service.start()
    assert error.value.rollback_error is not None
    assert backend.actions == ["start"]
    record = service._records()[0]
    assert record.state == TransactionState.RECOVERY_FAILED
    with pytest.raises(IdsOperationError):
        service.stop()
    backend.change("stop")
    recovery = PrivilegedIdsService(setup, backend=backend)
    assert recovery.recover(record.transaction_id)["state"] == "ROLLED_BACK"
    assert backend.actions == ["start", "stop"]


def test_unsealed_command_outcome_needs_manual_restoration(setup, monkeypatch):
    backend = Backend()
    service = PrivilegedIdsService(setup, backend=backend)
    original = service._write_receipt

    def crash(record, value):
        if value["phase"] == "applied":
            raise PowerLoss()
        original(record, value)

    monkeypatch.setattr(service, "_write_receipt", crash)
    with pytest.raises(PowerLoss):
        service.start()
    recovery = PrivilegedIdsService(setup, backend=backend)
    transaction_id = recovery._records()[0].transaction_id
    with pytest.raises(TransactionFailed):
        recovery.recover(transaction_id)
    assert backend.actions == ["start"]
    backend.change("stop")
    assert recovery.recover(transaction_id)["state"] == "ROLLED_BACK"


def test_lock_contention_and_audit_failure_prevent_mutation(setup):
    backend = Backend()
    service = PrivilegedIdsService(setup, backend=backend)
    lock = ControllerLock(setup.controller_lock_file)
    lock.acquire("another-controller")
    with lock, pytest.raises(LockHeldError):
        service.start()
    assert not backend.actions

    class BrokenAudit:
        def record(self, *args, **kwargs):
            raise AuditError("disk unavailable")

    service.audit = service.engine.audit = BrokenAudit()
    with pytest.raises(AuditError):
        service.start()
    assert not backend.actions


def test_engine_argv_capture_and_legacy_profile_refusal(setup):
    engine = IdsEngineLauncher(setup)
    command = engine.command()
    assert "--af-packet=eth0" in command
    assert "-q" not in command and "--nfq" not in command
    setup.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="eth0"\n')
    with pytest.raises(IdsOperationError, match="service_unit"):
        engine.command()


@pytest.mark.parametrize("kind", ["directory", "eve-link", "eve-hardlink"])
def test_engine_refuses_unsafe_log_targets_before_root_sensor_launch(setup, kind):
    logs = setup.suricata_log_dir
    if kind == "directory":
        saved = logs.with_name("real-logs")
        logs.rename(saved)
        logs.symlink_to(saved, target_is_directory=True)
    else:
        target = logs / "other"
        target.write_text("protected bytes")
        if kind == "eve-link":
            (logs / "eve.json").symlink_to(target)
        else:
            (logs / "eve.json").hardlink_to(target)
    with pytest.raises(IdsOperationError):
        IdsEngineLauncher(setup).command()


def test_engine_refuses_symlinked_pid_output(setup):
    setup.suricata_run_dir.mkdir(parents=True)
    target = setup.suricata_run_dir / "other"
    target.write_text("protected data")
    (setup.suricata_run_dir / "suricata.pid").symlink_to(target)
    with pytest.raises(IdsOperationError):
        IdsEngineLauncher(setup).command()


@pytest.mark.parametrize("kind", ["leaf", "parent"])
def test_engine_refuses_symlinked_trusted_paths(tmp_path, kind):
    directory = tmp_path / "real"
    directory.mkdir()
    (directory / "file").write_text("data")
    if kind == "leaf":
        path = tmp_path / "link"
        path.symlink_to(directory / "file")
    else:
        (tmp_path / "link").symlink_to(directory, target_is_directory=True)
        path = tmp_path / "link/file"
    with pytest.raises(IdsOperationError):
        trusted_hash(path, production=False)


@pytest.mark.parametrize("exception,shared_mode,foreign_component,leaf_mode,accepted", [
    (True, 0o1770, None, 0o600, True),
    (False, 0o1770, None, 0o600, False),
    (True, 0o0770, None, 0o600, False),
    (True, 0o1770, "shared", 0o600, False),
    (True, 0o1770, "private", 0o600, False),
    (True, 0o1770, None, 0o660, False),
])
def test_private_hash_sticky_parent_preserves_ownership_and_leaf_checks(
        tmp_path, monkeypatch, exception, shared_mode, foreign_component, leaf_mode, accepted):
    import hashlib
    import os
    shared = tmp_path / "shared"
    private = shared / "private"
    private.mkdir(parents=True)
    shared.chmod(shared_mode)
    private.chmod(0o700)
    leaf = private / "state.json"
    leaf.write_bytes(b"root-private state")
    leaf.chmod(leaf_mode)
    original = os.fstat

    def ownership(descriptor):
        metadata = list(original(descriptor))
        component = Path(os.readlink(f"/proc/self/fd/{descriptor}")).name
        metadata[4] = 1000 if component == foreign_component else 0
        return os.stat_result(metadata)

    monkeypatch.setattr(os, "fstat", ownership)
    if accepted:
        assert trusted_hash(leaf, production=True, allow_root_sticky_parents=exception) == (
            hashlib.sha256(b"root-private state").hexdigest())
    else:
        with pytest.raises(IdsOperationError):
            trusted_hash(leaf, production=True, allow_root_sticky_parents=exception)


def test_client_and_cli_use_fixed_helper_ops_and_uuid_only(setup):
    calls = []

    class Runner:
        def __init__(self, commands):
            self.commands = commands

        def run(self, name):
            definition = self.commands[name]
            calls.append(definition.argv)
            payload = json.dumps({"schema_version": 1, "status": "ok", "operation": name,
                                  "details": {"state": "COMMITTED", "transaction_id": "test-id"}})
            return CommandResult(name, definition.argv, 0, payload, "", False, False, False, "2026-12-08T00:00:00Z", 0.01)

    client = IdsService(setup, runner_factory=Runner)
    output = io.StringIO()
    assert main(["ids", "start", "--json"], paths=setup, stdout=output, ids_factory=lambda _: client) == 0
    assert json.loads(output.getvalue())["state"] == "COMMITTED"
    assert calls == [("/usr/bin/sudo", "-n", str(setup.installed_helper_file), "ids.start")]
    with pytest.raises(Exception, match="canonical UUID"):
        client.recover("../../etc/passwd")
    assert len(calls) == 1


def test_health_waits_for_initial_sensor_statistics(setup):
    backend = Backend()
    calls, sleeps = [], []

    def collect():
        calls.append(True)
        if len(calls) < 3:
            raise IdsOperationError("statistics not yet available")
        return {"status": "healthy", "checks": 15}

    backend.health = collect
    result = PrivilegedIdsService(setup, backend=backend, sleeper=sleeps.append).start()
    assert result["state"] == "COMMITTED"
    assert sleeps == [0.5, 0.5] and len(calls) == 3


def test_systemd_collection_of_inactive_unit_does_not_refuse_a_valid_start(setup):
    backend = Backend()

    def validate():
        backend.runtime = backend.value(False)
        return {"status": "validated"}

    backend.validate_start = validate
    assert PrivilegedIdsService(setup, backend=backend).start()["state"] == "COMMITTED"


def test_config_drift_blocks_rollback_without_stopping_changed_runtime(setup):
    backend = Backend()

    def drift(record):
        if record.state == TransactionState.APPLIED:
            setup.suricata_config_file.write_text("changed by administrator\n")
            raise RuntimeError("injected failure")

    service = PrivilegedIdsService(setup, backend=backend, transition_hook=drift)
    with pytest.raises(TransactionFailed):
        service.start()
    assert service._records()[0].state == TransactionState.RECOVERY_FAILED
    assert backend.actions == ["start"]


BUILD = "This is Suricata version 8.0.8 RELEASE\nAF_PACKET support: yes\nUnix socket enabled: yes\nDetection enabled: yes\nSystemd support: yes\n"


@pytest.mark.parametrize("damage", ["none", "version", "capture", "socket", "notify", "invalid-rules", "truncated"])
def test_engine_requires_supported_build_and_strict_rule_validation(setup, damage):
    class Runner:
        def __init__(self, commands):
            self.commands = commands

        def run(self, name):
            definition = self.commands[name]
            output = BUILD if name == "ids.build-info" else "validated"
            if name == "ids.build-info":
                output = output.replace({"version": "8.0.8", "capture": "AF_PACKET support: yes",
                                         "socket": "Unix socket enabled: yes", "notify": "Systemd support: yes"}.get(damage, "no-match"),
                                        {"version": "8.1.0", "capture": "AF_PACKET support: no",
                                         "socket": "Unix socket enabled: no", "notify": "Systemd support: no"}.get(damage, "no-match"))
            code = 1 if damage == "invalid-rules" and name == "ids.config-test" else 0
            return CommandResult(name, definition.argv, code, output, "", False,
                                 damage == "truncated", False, "2026-12-08T00:00:00Z", 0.01)

    engine = IdsEngineLauncher(setup, runner_factory=Runner)
    if damage == "none":
        assert engine.test()["capture_mode"] == "AF_PACKET"
    else:
        with pytest.raises(IdsOperationError):
            engine.test()


def test_status_is_unprivileged_and_creates_no_transaction_state(setup):
    commands = []

    class Runner:
        def __init__(self, value):
            self.commands = value

        def run(self, name):
            definition = self.commands[name]
            commands.append(definition.argv)
            return CommandResult(name, definition.argv, 0,
                'LoadState=loaded\nActiveState=inactive\nSubState=dead\nMainPID=0\nType=notify\nUnitFileState=disabled\n',
                "", False, False, False, "2026-12-08T00:00:00Z", 0.01)

    value = IdsService(setup, runner_factory=Runner).status()
    assert value["status"] == "stopped" and value["configured"] is True
    assert commands[0][:3] == ("/usr/bin/systemctl", "show", IDS_UNIT)
    assert not setup.privileged_state_dir.exists() and not setup.run_dir.exists()


@pytest.mark.parametrize("action", ["start", "stop", "transactions"])
def test_helper_dispatches_fixed_ids_actions_and_rejects_extra_operands(setup, action):
    class Helper:
        def __getattr__(self, name):
            assert name == "ids_" + action
            return lambda: {"state": "COMMITTED"}

    output = io.StringIO()
    assert privileged_helper.main(["ids." + action], paths=setup, stdout=output,
                                  service_factory=lambda _: Helper()) == 0
    assert json.loads(output.getvalue())["details"]["state"] == "COMMITTED"
    with pytest.raises(SystemExit):
        privileged_helper.build_parser().parse_args(["ids." + action, "ssh.service"])


def test_health_configuration_restricts_unit_to_mode(setup):
    from meercata.health_config import load_health_config
    from meercata.errors import HealthConfigurationError
    value = setup.controller_config_file.read_text()
    assert load_health_config(setup).systemd_unit == IDS_UNIT
    setup.controller_config_file.write_text(value.replace('mode="ids"', 'mode="ips"'))
    with pytest.raises(HealthConfigurationError, match="allowlisted"):
        load_health_config(setup)
