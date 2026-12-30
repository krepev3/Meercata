from dataclasses import asdict, replace
import io
import json
from pathlib import Path
from types import SimpleNamespace

import pytest

from meercata.errors import IdsOperationError
from meercata.ids_network_recovery import (
    Counters, Link, NetworkRecovery, RecoveryBackend, RecoveryLimits,
    capture_counters, decide, initial_state, main, validate_state,
)
from meercata.locking import ControllerLock
from meercata.paths import MeercataPaths


CONTEXT = ["boot", "configuration", "42", "a" * 32]
LIMITS = RecoveryLimits()


def step(state, now, *, up=True, changes=0, packets=1000, drops=0, source="iface-stat",
         context=None, uptime=100, counters=True, unix_now=None, ifindex=3):
    return decide(state, context=context or CONTEXT, link=Link(up, ifindex, changes),
                  uptime=uptime, now=now, unix_now=10000 + now if unix_now is None else unix_now,
                  counters=Counters(source, packets, drops, now) if counters else None)


def armed():
    state, _ = step(initial_state(), 100)
    state, _ = step(state, 105, up=False, changes=1, counters=False)
    state, _ = step(state, 110, changes=2)
    state, action = step(state, 125, changes=2)
    assert action == "counter-baseline"
    return state


def bad_intervals(state):
    actions = []
    for index in range(1, 4):
        state, action = step(state, 125 + index * 5, changes=2,
                             packets=1000 + index * 100, drops=index * 20)
        actions.append(action)
    return state, actions


def test_loss_without_a_link_episode_does_not_restart():
    state, _ = step(initial_state(), 100, drops=500)
    for i in range(1, 10):
        state, action = step(state, 100 + i * 5, packets=1000 + i * 100, drops=500 + i * 30)
        assert action == "observing"


def test_known_outage_requires_stable_link_and_three_fresh_bad_intervals():
    state = armed()
    original = json.loads(json.dumps(state))
    state, actions = bad_intervals(state)
    assert actions == ["sampling-loss", "sampling-loss", "restart"]
    assert original["sample"]["packets"] == 1000
    assert state["bad"] == 3
    assert state["loss_intervals"] == [
        {"at": 130, "packets": 100, "drops": 20},
        {"at": 135, "packets": 100, "drops": 20},
        {"at": 140, "packets": 100, "drops": 20},
    ]


def test_carrier_change_detects_a_disconnect_between_ticks():
    state, _ = step(initial_state(), 100)
    state, action = step(state, 105, changes=2)
    assert action == "settling" and state["episode"]
    assert state["up_since"] == 105


def test_ifindex_change_is_a_new_link_episode():
    state, _ = step(initial_state(), 100)
    state, action = step(state, 105, ifindex=4)
    assert action == "settling" and state["episode"]


def test_down_link_never_restarts_and_startup_grace_does_not_accumulate_loss():
    state, _ = step(initial_state(), 100, up=False)
    for now in (105, 110, 200):
        state, action = step(state, now, up=False)
        assert action == "waiting-for-link"
    state, action = step(state, 205, changes=2, uptime=0)
    state, action = step(state, 225, changes=2, uptime=19)
    assert action == "settling" and state["bad"] == 0 and state["sample"] is None


def test_lifetime_drops_with_zero_interval_drops_are_healthy():
    state = armed()
    state["sample"]["drops"] = 500
    for now, packets in ((130, 1100), (135, 1200), (140, 1300)):
        state, action = step(state, now, changes=2, packets=packets, drops=500)
        assert action == "capture-healthy"
    assert state["bad"] == 0 and not state["loss_intervals"]


def test_healthy_interval_breaks_the_persistent_loss_sequence():
    state = armed()
    state, _ = step(state, 130, changes=2, packets=1100, drops=20)
    state, action = step(state, 135, changes=2, packets=1200, drops=20)
    assert action == "capture-healthy" and state["bad"] == 0
    state, action = step(state, 140, changes=2, packets=1300, drops=40)
    assert action == "sampling-loss" and state["bad"] == 1


@pytest.mark.parametrize("kwargs", [
    {"packets": 999}, {"source": "dump-counters"}, {"counters": False},
    {"now": 160}, {"context": ["new-boot", "configuration", "42", "a" * 32]},
    {"context": ["boot", "new-configuration", "42", "a" * 32]},
    {"context": ["boot", "configuration", "43", "b" * 32]},
])
def test_counter_uncertainty_gap_or_epoch_change_cannot_restart(kwargs):
    state = armed()
    arguments = {"now": 130, "changes": 2, "packets": 1100, "drops": 20}
    arguments.update(kwargs)
    state, action = step(state, **arguments)
    assert action != "restart" and state["bad"] == 0


def test_episode_expires_and_low_packet_counts_cannot_trigger_restart():
    state = armed()
    for i in range(1, 4):
        state, action = step(state, 125 + 5 * i, changes=2, packets=1000 + i, drops=i)
        assert action == "capture-healthy"
    state, action = step(state, 411, changes=2, packets=2000, drops=500)
    assert action == "episode-expired"


@pytest.mark.parametrize("attempts, expected", [
    ([{"boot_id": "boot", "boot_seconds": 100, "unix_seconds": 10100}], "cooldown"),
    ([{"boot_id": "older", "boot_seconds": 1, "unix_seconds": 10050},
      {"boot_id": "older", "boot_seconds": 2, "unix_seconds": 10100}], "restart-budget-exhausted"),
    ([{"boot_id": "boot", "boot_seconds": 100, "unix_seconds": 20000}], "clock-review-required"),
])
def test_restart_budget_cooldown_and_wall_clock_rollback(attempts, expected):
    state = armed()
    state["attempts"] = attempts
    state, actions = bad_intervals(state)
    assert actions[-1] == expected


def test_expired_attempt_budget_does_not_block_a_new_valid_episode():
    state = armed()
    state["attempts"] = [{"boot_id": "older", "boot_seconds": 1, "unix_seconds": 1}]
    state, actions = bad_intervals(state)
    assert actions[-1] == "restart" and state["attempts"] == []


def test_durable_unfinished_intent_never_retries_even_after_a_boot_change():
    state = armed()
    state["pending"] = "00000000-0000-4000-8000-000000000001"
    state, action = step(state, 150, context=["new-boot", "config", "99", "c" * 32])
    assert action == "operator-review-required"


@pytest.mark.parametrize("counter", [
    Counters(None, 100, 0, 0), Counters("iface-stat", True, 0, 0),
    Counters("iface-stat", 1, 2, 0), Counters("iface-stat", 1, 0, float("nan")),
])
def test_invalid_measurements_are_refused(counter):
    with pytest.raises(IdsOperationError):
        counter.validate()


def health(runtime, packets, drops, *, healthy=True):
    healthy_ids = ("configuration", "service", "interface", "suricata_socket",
                   "eve_freshness", "disk", "memory", "suricata_memcap")
    checks = [{"id": key, "status": "healthy", "required": True, "observed": {}}
              for key in healthy_ids]
    checks += [
        {"id": "process", "status": "healthy", "required": True,
         "observed": {"pids": [int(runtime["MainPID"])]}},
        {"id": "capture_mode", "status": "healthy", "required": True, "observed": "AF_PACKET_DEV"},
        {"id": "capture_interface", "status": "healthy", "required": True, "observed": ["veth0"]},
        {"id": "packet_loss", "status": "healthy" if healthy else "critical", "required": True,
         "observed": {"packets": packets, "drops": drops, "source": "iface-stat"}},
        {"id": "packet_progress", "status": "healthy", "required": True,
         "observed": {"packets": packets - drops}},
        {"id": "stream_gaps", "status": "healthy", "required": True, "observed": {"gaps": 0}},
    ]
    return {"mode": "ids", "status": "healthy" if healthy else "critical",
            "exit_code": 0 if healthy else 2, "checks": checks}


class FakeBackend:
    def __init__(self, clock):
        self.clock = clock
        self.pid, self.invocation, self.started = 42, "a" * 32, 0
        self.link_value = Link(True, 3, 0)
        self.packets, self.drops = 1000, 0
        self.restarts, self.health_calls = 0, 0
        self.active, self.loss, self.conflict = True, True, False
        self.on_restart = lambda: None
        self.on_verify = lambda: None
        self.restart_error = None
        self.verification_loss = False
        self.decoder_stalled = False

    def runtime(self):
        return {"ActiveState": "active" if self.active else "inactive",
                "SubState": "running" if self.active else "dead",
                "MainPID": str(self.pid) if self.active else "0",
                "InvocationID": self.invocation, "Type": "notify",
                "ActiveEnterTimestampMonotonic": str(self.started * 1_000_000),
                "InactiveEnterTimestampMonotonic": "0",
                "started_boot_seconds": self.started}

    def link(self, _interface):
        return self.link_value

    def health(self):
        self.health_calls += 1
        self.packets += 100
        loss = self.loss if self.restarts == 0 else self.verification_loss
        self.drops += 20 if loss else 0
        result = health(self.runtime(), self.packets, self.drops, healthy=not loss)
        if self.decoder_stalled and self.restarts:
            next(c for c in result["checks"] if c["id"] == "packet_progress")["observed"]["packets"] = 0
        return result

    def verify_target(self, *_):
        self.on_verify()
        if self.conflict:
            raise IdsOperationError("another IDS/IPS operation is active")

    def try_restart(self):
        self.on_restart()
        self.restarts += 1
        if self.restart_error:
            raise self.restart_error
        self.pid, self.invocation, self.started = 43, "b" * 32, self.clock["now"]
        self.packets, self.drops = 0, 0


@pytest.fixture
def fixture(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    (paths.config_dir / "ids-network-recovery.toml").write_text("schema_version=1\nenabled=true\n")
    paths.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="veth0"\n')
    paths.suricata_config_dir.mkdir()
    paths.suricata_config_file.write_text("qualification fixture\n")
    paths.suricata_rules_dir.mkdir(parents=True)
    (paths.suricata_rules_dir / "suricata.rules").write_text("fixture rule\n")
    clock = {"now": 100.0}
    def sleep(value):
        clock["now"] += value
    backend = FakeBackend(clock)
    guard = NetworkRecovery(paths, backend=backend, clock=lambda: clock["now"],
                            unix_clock=lambda: 10000 + clock["now"], sleeper=sleep)
    return SimpleNamespace(paths=paths, clock=clock, backend=backend, guard=guard)


def drive(f):
    f.guard.check()
    f.clock["now"] = 105
    f.backend.link_value = Link(False, 3, 1)
    assert f.guard.check()["status"] == "waiting-for-link"
    f.clock["now"] = 110
    f.backend.link_value = Link(True, 3, 2)
    assert f.guard.check()["status"] == "settling"
    for now in (125, 130, 135):
        f.clock["now"] = now
        f.guard.check()
    f.clock["now"] = 140
    return f.guard.check()


def test_complete_recovery_preserves_intent_audit_and_new_epoch_verification(fixture):
    f = fixture
    intents = []
    f.backend.on_restart = lambda: intents.append(f.guard.load())
    report = drive(f)
    assert report["status"] == "recovered"
    assert f.backend.restarts == 1
    assert intents[0]["pending"] == report["recovery_id"]
    assert len(intents[0]["loss_intervals"]) == 3
    assert len(intents[0]["attempts"]) == 1
    receipt = json.loads((f.guard.directory / (report["recovery_id"] + ".json")).read_text())
    assert receipt["phase"] == "verified"
    assert receipt["before"]["MainPID"] == "42" and receipt["after"]["MainPID"] == "43"
    assert report["verification"]["last_decoder_packets"] > report["verification"]["first_decoder_packets"]
    assert report["verification"]["first"]["drops"] == report["verification"]["last"]["drops"] == 0
    assert f.guard.load()["pending"] is None
    assert f.guard.load()["loss_intervals"] == []
    logs = [json.loads(line) for line in f.paths.privileged_audit_file.read_text().splitlines()]
    assert [r["event"] for r in logs] == [
        "ids.network_recovery.requested", "ids.network_recovery.verified"]
    f.clock["now"] += 5
    assert f.guard.check()["status"] == "observing"
    assert f.backend.restarts == 1


def test_disabled_and_missing_opt_in_have_no_backend_or_state_side_effects(fixture):
    f = fixture
    policy = f.paths.config_dir / "ids-network-recovery.toml"
    policy.write_text("schema_version=1\nenabled=false\n")
    f.paths.controller_config_file.unlink()
    assert f.guard.check()["status"] == "disabled"
    policy.unlink()
    assert f.guard.check()["status"] == "disabled"
    assert not f.guard.directory.exists() and f.backend.health_calls == 0


@pytest.mark.parametrize("contents", [
    "schema_version=1\nenabled=1\n", "schema_version=true\nenabled=true\n",
    'schema_version=1\nenabled=true\nunit="other.service"\n',
])
def test_policy_cannot_add_a_target_or_coerce_boolean_values(fixture, contents):
    (fixture.paths.config_dir / "ids-network-recovery.toml").write_text(contents)
    with pytest.raises(IdsOperationError):
        fixture.guard.check()
    assert fixture.backend.restarts == 0


@pytest.mark.parametrize("mode, unit", [("ips", ""), ("ids", "meercata-suricata-ids.service")])
def test_non_distribution_passive_configuration_is_refused(fixture, mode, unit):
    f = fixture
    f.paths.controller_config_file.write_text(
        f'schema_version=1\n[health]\nmode="{mode}"\ninterface="veth0"\nservice_unit="{unit}"\n')
    with pytest.raises(IdsOperationError, match="distribution-service"):
        f.guard.check()
    assert f.backend.restarts == 0


def test_intentionally_stopped_sensor_is_never_started(fixture):
    f = fixture
    f.backend.active = False
    assert f.guard.check()["status"] == "sensor-not-running"
    assert f.backend.restarts == 0 and f.backend.health_calls == 0


def test_controller_lock_contention_prevents_observation_or_mutation(fixture):
    f = fixture
    lock = ControllerLock(f.paths.controller_lock_file)
    lock.acquire("other-transaction")
    with lock:
        assert f.guard.check()["status"] == "controller-busy"
    assert f.backend.health_calls == 0 and f.backend.restarts == 0


def test_incomplete_authoritative_transaction_blocks_recovery(fixture):
    f = fixture
    f.paths.privileged_transactions_dir.mkdir(parents=True)
    (f.paths.privileged_transactions_dir / "pending.json").write_text('{"state":"APPLIED"}')
    with pytest.raises(IdsOperationError, match="transaction needs recovery"):
        drive(f)
    assert f.backend.restarts == 0 and f.guard.load()["pending"] is None


def test_conflicting_ips_state_refuses_restart(fixture):
    fixture.backend.conflict = True
    with pytest.raises(IdsOperationError, match="another IDS/IPS"):
        drive(fixture)
    assert fixture.backend.restarts == 0


def test_runtime_change_at_commit_refuses_restart(fixture):
    fixture.backend.on_verify = lambda: setattr(fixture.backend, "invocation", "c" * 32)
    with pytest.raises(IdsOperationError, match="sensor or link changed"):
        drive(fixture)
    assert fixture.backend.restarts == 0


def test_policy_disabled_during_final_preflight_refuses_restart(fixture):
    f = fixture
    f.backend.on_verify = lambda: (f.paths.config_dir / "ids-network-recovery.toml").write_text(
        "schema_version=1\nenabled=false\n")
    with pytest.raises(IdsOperationError, match="configuration changed before recovery"):
        drive(f)
    assert f.backend.restarts == 0


@pytest.mark.parametrize("failure", [RuntimeError("restart failed"), KeyboardInterrupt()])
def test_restart_failure_or_interrupt_keeps_a_durable_intent_and_never_retries(fixture, failure):
    f = fixture
    f.backend.restart_error = failure
    with pytest.raises(type(failure)):
        drive(f)
    state = f.guard.load()
    assert state["pending"] and len(state["attempts"]) == 1
    f.clock["now"] += 4000
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1


@pytest.mark.parametrize("kind", ["loss", "decoder-stalled"])
def test_failed_post_restart_verification_requires_review(fixture, kind):
    f = fixture
    f.backend.verification_loss = kind == "loss"
    f.backend.decoder_stalled = kind == "decoder-stalled"
    f.guard.limits = replace(LIMITS, verification_seconds=30)
    with pytest.raises(IdsOperationError, match="did not verify"):
        drive(f)
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1
    state = f.guard.load()
    receipt = json.loads((f.guard.directory / (state["pending"] + ".json")).read_text())
    observation = receipt["verification_last_observation"]
    assert observation["expected_pid"] == "43"
    assert observation["observed_pids"] == [43]
    if kind == "loss":
        assert observation["sample"]["drops"] > 0
        assert any(row["id"] == "packet_loss" for row in observation["unhealthy_checks"])
    else:
        assert observation["sample"]["drops"] == 0 and observation["decoder_packets"] == 0


def test_verification_waits_through_unavailable_socket_observations(fixture):
    f = fixture
    original = f.backend.health
    post_restart = []

    def cold_socket():
        report = original()
        if f.backend.restarts:
            post_restart.append(report)
            if len(post_restart) == 1:
                report.update(status="critical", exit_code=2)
                for row in report["checks"]:
                    if row["id"] in {"suricata_socket", "process", "packet_progress", "packet_loss"}:
                        row.update(status="unknown", observed=None)
        return report

    f.backend.health = cold_socket
    assert drive(f)["status"] == "recovered"
    assert len(post_restart) == 3
    assert f.backend.restarts == 1


def test_stream_gap_blocks_recovery_even_when_capture_drops_are_zero(fixture):
    f = fixture
    original = f.backend.health

    def stream_gap():
        report = original()
        if f.backend.restarts:
            report.update(status="degraded", exit_code=1)
            report["checks"][-1] = {"id": "stream_gaps", "status": "degraded",
                                    "summary": "TCP reassembly gap rate is 0.029709%"}
        return report

    f.backend.health = stream_gap
    with pytest.raises(IdsOperationError, match="did not verify"):
        drive(f)
    pending = f.guard.load()["pending"]
    receipt = json.loads((f.guard.directory / (pending + ".json")).read_text())
    observation = receipt["verification_last_observation"]
    assert observation["sample"]["drops"] == 0
    assert [row["id"] for row in observation["unhealthy_checks"]] == ["stream_gaps"]
    assert f.guard.check()["status"] == "operator-review-required"


def test_failed_verification_records_an_unrelated_health_blocker_without_relaxing_gate(fixture):
    f = fixture
    original = f.backend.health
    def unhealthy_after_restart():
        report = original()
        if f.backend.restarts:
            report.update(status="critical", exit_code=2)
            row = next(row for row in report["checks"] if row["id"] == "memory")
            row.update(status="critical", summary="fixture memory pressure " + "x" * 1000)
        return report
    f.backend.health = unhealthy_after_restart
    f.guard.limits = replace(LIMITS, verification_seconds=30)
    with pytest.raises(IdsOperationError, match="did not verify"):
        drive(f)
    state = f.guard.load()
    receipt = json.loads((f.guard.directory / (state["pending"] + ".json")).read_text())
    observation = receipt["verification_last_observation"]
    assert observation["sample"] is None and observation["health_status"] == "critical"
    blocker = next(row for row in observation["unhealthy_checks"] if row["id"] == "memory")
    assert len(blocker["summary"]) == 300
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1


def test_operator_acknowledgement_preserves_budget_and_has_no_service_action(fixture):
    f = fixture
    f.backend.restart_error = RuntimeError("interrupted")
    with pytest.raises(RuntimeError):
        drive(f)
    attempts = f.guard.load()["attempts"]
    assert f.guard.acknowledge()["restart_budget_preserved"] is True
    state = f.guard.load()
    assert state["pending"] is None and state["attempts"] == attempts and state["context"] is None
    assert f.backend.restarts == 1


def test_audit_failure_prevents_any_service_change(fixture, monkeypatch):
    def fail(*args, **kwargs):
        raise IdsOperationError("audit unavailable")
    monkeypatch.setattr(fixture.guard.audit, "record", fail)
    with pytest.raises(IdsOperationError, match="audit unavailable"):
        drive(fixture)
    assert fixture.backend.restarts == 0


def test_symlinked_state_is_refused_without_touching_target(fixture, tmp_path):
    f = fixture
    f.guard.prepare()
    victim = tmp_path / "victim"
    victim.write_text("unchanged")
    f.guard.state_file.symlink_to(victim)
    with pytest.raises(IdsOperationError):
        f.guard.check()
    assert victim.read_text() == "unchanged" and f.backend.restarts == 0


def test_root_guard_precedes_policy_or_backend_access(monkeypatch):
    monkeypatch.setattr("meercata.ids_network_recovery.os.geteuid", lambda: 1000)
    stdout, stderr = io.StringIO(), io.StringIO()
    assert main(["check"], stdout=stdout, stderr=stderr) == 3
    assert "requires effective root" in stderr.getvalue() and not stdout.getvalue()


@pytest.mark.parametrize("field, value", [
    ("disk", "critical"), ("suricata_socket", "critical"),
    ("capture_interface", "unknown"), ("configuration", "critical"),
])
def test_unrelated_or_unverified_health_never_becomes_restart_evidence(fixture, field, value):
    runtime = fixture.backend.runtime()
    report = health(runtime, 1000, 300, healthy=False)
    next(row for row in report["checks"] if row["id"] == field)["status"] = value
    assert capture_counters(report, SimpleNamespace(interface="veth0"), runtime, 100) is None


def test_wrong_capture_mode_or_process_identity_is_not_recovery_evidence(fixture):
    runtime = fixture.backend.runtime()
    report = health(runtime, 1000, 300, healthy=False)
    next(row for row in report["checks"] if row["id"] == "capture_mode")["observed"] = "NFQ"
    assert capture_counters(report, SimpleNamespace(interface="veth0"), runtime, 100) is None
    report = health(runtime, 1000, 300, healthy=False)
    next(row for row in report["checks"] if row["id"] == "process")["observed"]["pids"] = [99]
    assert capture_counters(report, SimpleNamespace(interface="veth0"), runtime, 100) is None


@pytest.mark.parametrize("key, value", [
    ("bad", True), ("attempts", "invalid"), ("schema_version", True),
    ("pending", 1), ("context", ["too-short"]), ("loss_intervals", [{}]),
])
def test_corrupt_persistent_state_is_refused(key, value):
    state = initial_state()
    state[key] = value
    with pytest.raises((IdsOperationError, TypeError, ValueError)):
        validate_state(state)


def test_cli_cannot_accept_a_service_target(monkeypatch):
    with pytest.raises(SystemExit) as stopped:
        main(["check", "--unit", "ssh.service"])
    assert stopped.value.code == 2


def test_production_adapter_uses_only_fixed_bounded_systemd_commands(fixture, monkeypatch):
    monkeypatch.setattr("meercata.ids_network_recovery.time.clock_gettime", lambda _: 1000)
    monkeypatch.setattr("meercata.ids_network_recovery.time.monotonic", lambda: 900)
    calls = []
    def runner(definitions):
        calls.extend(definitions.values())
        def execute(command_id):
            output = ("1000000\n" if command_id == "network-recovery.start-time" else
                      "ActiveState=active\nSubState=running\nMainPID=42\nInvocationID=" + "a" * 32 + "\n")
            return SimpleNamespace(succeeded=True, stdout_truncated=False,
                                   stderr_truncated=False, stdout=output)
        return SimpleNamespace(run=execute)
    backend = RecoveryBackend(fixture.paths, runner_factory=runner)
    assert backend.runtime()["started_boot_seconds"] == 101
    backend.try_restart()
    assert calls[-1].argv == ("/usr/bin/systemctl", "try-restart", "suricata.service")
    assert calls[-1].timeout_seconds == 170
    assert all(command.argv[0] == "/usr/bin/systemctl" for command in calls)
    assert not any("start" in command.argv or "restart" in command.argv for command in calls)


def test_pending_receipt_does_not_disappear_when_verification_audit_fails(fixture, monkeypatch):
    original = fixture.guard.audit.record
    def fail_on_verified(event, **kwargs):
        if event.endswith(".verified"):
            raise IdsOperationError("audit full after recovery")
        return original(event, **kwargs)
    monkeypatch.setattr(fixture.guard.audit, "record", fail_on_verified)
    with pytest.raises(IdsOperationError, match="audit full"):
        drive(fixture)
    assert fixture.backend.restarts == 1
    assert fixture.guard.load()["pending"] is not None
    assert fixture.guard.check()["status"] == "operator-review-required"


def test_down_interface_does_not_read_unavailable_carrier(monkeypatch):
    calls = []
    def read(path, *args, **kwargs):
        calls.append(path.name)
        if path.name == "carrier":
            raise OSError(22, "Invalid argument")
        return {"ifindex": "3", "carrier_changes": "2", "operstate": "down"}[path.name]
    monkeypatch.setattr(Path, "read_text", read)
    assert RecoveryBackend.link(None, "veth0") == Link(False, 3, 2)
    assert "carrier" not in calls


def test_rapid_checks_do_not_count_a_burst_as_persistent_loss():
    state = armed()
    for now in (126, 127, 128, 129):
        state, action = step(state, now, changes=2, packets=1100, drops=20)
        assert action == "waiting-for-sample"
        assert state["bad"] == 0 and state["sample"]["at"] == 125
    state, action = step(state, 130, changes=2, packets=1100, drops=20)
    assert action == "sampling-loss" and state["bad"] == 1


def test_persistent_loss_count_cannot_outlive_its_evidence():
    state = initial_state()
    state["bad"] = 3
    with pytest.raises(IdsOperationError, match="does not match its evidence"):
        validate_state(state)


def gap_warning(report, *, status="degraded", gaps=5):
    report.update(status=status, exit_code=1 if status == "degraded" else 2)
    stream = next(c for c in report["checks"] if c["id"] == "stream_gaps")
    stream.update(status=status, observed={"gaps": gaps},
                  summary="TCP reassembly gap rate exceeds threshold")
    return report


def test_transient_stream_gap_warning_gets_time_but_requires_two_healthy_samples(fixture):
    f = fixture
    original = f.backend.health
    healthy_samples = []

    def health_during_restart():
        report = original()
        if f.backend.restarts:
            age = f.clock["now"] - f.backend.started
            if age < 170:
                return gap_warning(report)
            healthy_samples.append(age)
        return report

    f.backend.health = health_during_restart
    report = drive(f)
    assert report["status"] == "recovered"
    assert healthy_samples == [170, 175]
    assert report["verification"]["stream_gap_grace_used"] is True
    assert report["verification"]["first"]["at"] == f.backend.started + 170
    assert report["verification"]["last"]["at"] == f.backend.started + 175
    assert f.backend.restarts == 1
    assert f.guard.load()["pending"] is None
    assert len(f.guard.load()["attempts"]) == 1


@pytest.mark.parametrize("problem", ["critical", "loss", "stalled", "other", "unknown", "missing"])
def test_stream_gap_grace_requires_confirmed_progress_and_no_other_blocker(fixture, problem):
    f = fixture
    original = f.backend.health

    def blocked():
        report = original()
        if f.backend.restarts:
            gap_warning(report, status="critical" if problem == "critical" else "degraded")
            if problem == "other":
                report["checks"].append({"id": "process_resources", "status": "degraded"})
            if problem == "unknown":
                report["checks"][-1].update(status="unknown")
            if problem == "missing":
                report["checks"][-1].pop("observed")
        return report

    f.backend.decoder_stalled = problem == "stalled"
    f.backend.verification_loss = problem == "loss"
    f.backend.health = blocked
    with pytest.raises(IdsOperationError, match="did not verify"):
        drive(f)
    assert f.clock["now"] - f.backend.started == LIMITS.verification_seconds
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1


def test_persistent_stream_gap_grace_is_bounded_and_audited(fixture):
    f = fixture
    original = f.backend.health
    f.backend.health = lambda: gap_warning(original()) if f.backend.restarts else original()
    with pytest.raises(IdsOperationError, match="did not verify"):
        drive(f)
    assert f.clock["now"] - f.backend.started == 210
    state = f.guard.load()
    receipt = json.loads((f.guard.directory / (state["pending"] + ".json")).read_text())
    assert receipt["phase"] == "operator-review-required"
    assert receipt["verification_last_observation"]["stream_gap_grace_used"] is True
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1


@pytest.mark.parametrize("problem", ["drops", "link-replaced", "stalled", "counter-reset", "health",
                                     "missing-stream-check"])
def test_stream_gap_grace_ends_when_evidence_becomes_unsafe(fixture, problem):
    f = fixture
    original = f.backend.health

    def trouble():
        if not f.backend.restarts:
            return original()
        if f.clock["now"] - f.backend.started >= 95:
            if problem == "drops":
                f.backend.verification_loss = True
            if problem == "link-replaced":
                f.backend.link_value = Link(True, 99, 2)
            if problem == "stalled":
                f.backend.packets -= 100
            if problem == "counter-reset":
                f.backend.packets = 0
            if problem == "missing-stream-check":
                report = original()
                report["checks"] = [c for c in report["checks"] if c["id"] != "stream_gaps"]
                return report
            if problem == "health":
                report = original()
                report.update(status="critical", exit_code=2)
                next(c for c in report["checks"] if c["id"] == "disk")["status"] = "critical"
                return report
        return gap_warning(original())

    f.backend.health = trouble
    with pytest.raises(IdsOperationError):
        drive(f)
    assert 95 <= f.clock["now"] - f.backend.started <= 130
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1


def test_late_healthy_reply_cannot_extend_the_hard_deadline(fixture):
    f = fixture
    original = f.backend.health

    def delayed():
        report = original()
        if f.backend.restarts:
            age = f.clock["now"] - f.backend.started
            if age < 200:
                return gap_warning(report)
            if age == 205:
                f.clock["now"] += 6
        return report

    f.backend.health = delayed
    with pytest.raises(IdsOperationError, match="did not verify"):
        drive(f)
    assert f.guard.check()["status"] == "operator-review-required"
    assert f.backend.restarts == 1
