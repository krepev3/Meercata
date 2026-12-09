import io
import json
import os
import shutil
import subprocess
from pathlib import Path

import pytest
import yaml

from meercata.cli import main
from meercata.errors import IdsOperationError, LockHeldError, TransactionFailed
from meercata.locking import ControllerLock
from meercata.models import TransactionState
from meercata.network_interfaces import edit_controller, edit_suricata, list_interfaces, validate_interface
from meercata.paths import MeercataPaths
from meercata.privileged_ids import PrivilegedIdsService
from meercata.privileged_interface import InterfaceConfiguration

TOML = b'''# operator settings\nschema_version = 1\n[health]\nmode = "ids"\ninterface = "eth0" # sensor\n[monitor_delivery]\nenabled = false\n'''
YAML = b'''%YAML 1.1\n---\n# preserve capture tuning\naf-packet:\n  - interface: eth0 # sensor\n    threads: 2\n    cluster-type: cluster_flow\n  - interface: default\n    use-mmap: yes\noutputs: []\n'''


class PowerLoss(BaseException):
    pass


class Backend:
    def __init__(self, paths, active=False):
        self.paths, self.sequence, self.actions = paths, 0, []
        self.bad_validation, self.bad_target, self.conflict = False, False, False
        self.runtime = self.value(active)

    def value(self, active):
        self.sequence += 1
        return {"LoadState": "loaded", "ActiveState": "active" if active else "inactive",
                "SubState": "running" if active else "dead", "Type": "notify",
                "MainPID": str(100 + self.sequence) if active else "0",
                "InvocationID": str(self.sequence),
                "ActiveEnterTimestampMonotonic": str(self.sequence * 10),
                "InactiveEnterTimestampMonotonic": str(self.sequence * 10 + 1)}

    def show(self, unit):
        assert unit in {"suricata.service", "meercata-suricata-ids.service"}
        return dict(self.runtime)

    def check(self, unit, runtime):
        if self.conflict:
            raise IdsOperationError("another sensor is active")

    def validate(self, candidate, unit):
        yaml.safe_load(candidate.read_text())
        if self.bad_validation:
            raise IdsOperationError("strict validation failed")

    def change(self, action, unit):
        self.actions.append(action)
        self.runtime = self.value(action == "start")

    def verify(self, unit, interface):
        if self.bad_target and interface == "wlan0":
            raise IdsOperationError("new interface verification failed")
        actual = yaml.safe_load(self.paths.suricata_config_file.read_text())["af-packet"][0]["interface"]
        assert actual == interface
        return {"interface": interface, "capture_mode": "AF_PACKET_DEV"}


@pytest.fixture
def setup(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    paths.suricata_config_dir.mkdir(parents=True)
    paths.controller_config_file.write_bytes(TOML)
    paths.suricata_config_file.write_bytes(YAML)
    paths.controller_config_file.chmod(0o640)
    paths.suricata_config_file.chmod(0o640)
    return paths


def service(paths, active=False, **kwargs):
    backend = Backend(paths, active)
    interfaces = lambda name: {"name": name, "ifindex": 2 if name == "eth0" else 3,
                                "state": "up", "kind": "ethernet"}
    return InterfaceConfiguration(paths, backend=backend, interfaces=interfaces, **kwargs), backend


def apply(s, target="wlan0"):
    return s.apply(target, s.plan(target)["plan_sha256"])


def test_read_only_inventory_only_lists_existing_ethernet_compatible_interfaces(setup, tmp_path):
    root = tmp_path / "sysnet"
    for name, kind in [("eth0", 1), ("wlan0", 1), ("lo", 772), ("tun0", 65534)]:
        directory = root / name
        directory.mkdir(parents=True)
        (directory / "ifindex").write_text("2")
        (directory / "type").write_text(str(kind))
        (directory / "operstate").write_text("up")
    (root / "wlan0/wireless").mkdir()
    value = list_interfaces(setup, root=root, detector=lambda **kwargs: {"status": "no-connection", "interface": None})
    assert [entry["name"] for entry in value["interfaces"]] == ["eth0", "wlan0"]
    assert value["interfaces"][0]["current"]
    assert value["interfaces"][1]["kind"] == "wifi"
    assert not setup.privileged_state_dir.exists()


@pytest.mark.parametrize("name", ["lo", "../eth0", "--help", "eth0;id", "eth0\n", "a" * 16, "eth0:1"])
def test_invalid_interface_names_refuse_before_commands(name):
    with pytest.raises(IdsOperationError):
        validate_interface(name)


def test_edits_preserve_comments_tuning_other_tables_and_crlf():
    updated, previous = edit_suricata(YAML, "wlan0")
    assert previous == "eth0"
    assert updated == YAML.replace(b"interface: eth0", b'interface: "wlan0"')
    raw = TOML.replace(b"\n", b"\r\n")
    assert edit_controller(raw, "wlan0") == raw.replace(b'interface = "eth0"', b'interface = "wlan0"')
    assert edit_suricata(updated, "wlan0")[0] == updated
    assert edit_controller(TOML.replace(b'"eth0"', b"'wlan0'"), "wlan0").find(b"'wlan0'") > 0


@pytest.mark.parametrize("raw", [
    b"af-packet: [{interface: eth0}, {interface: eth1}]\n",
    b"af-packet: [{interface: eth0, copy-mode: ips}]\n",
    b"af-packet: [{interface: eth0, copy-mode: tap, copy-iface: eth1}]\n",
    b"af-packet: [{interface: eth0, interface: eth1}]\n",
    b"af-packet: [{interface: eth0}]\naf-packet: [{interface: eth1}]\n",
    b"af-packet: [{interface: eth0}]\ninclude: other.yaml\n",
    b"af-packet: [&sensor {interface: eth0}]\n",
    b"af-packet: [{interface: !!str eth0}]\n",
    b"af-packet: [{interface: default}]\n",
    b"af-packet: [!custom eth0]\n",
])
def test_ambiguous_or_inline_yaml_requires_manual_configuration(raw):
    with pytest.raises(IdsOperationError):
        edit_suricata(raw, "wlan0")


def test_stopped_sensor_updates_both_files_preserving_modes_and_xattrs(setup):
    os.setxattr(setup.controller_config_file, "user.meercata-test", b"preserve")
    s, backend = service(setup)
    plan = s.plan("wlan0")
    assert plan["changed"] and not plan["restart_required"]
    assert not setup.privileged_state_dir.exists()
    value = s.apply("wlan0", plan["plan_sha256"])
    assert value["state"] == "COMMITTED"
    assert not backend.actions
    assert b'interface = "wlan0"' in setup.controller_config_file.read_bytes()
    assert b'interface: "wlan0"' in setup.suricata_config_file.read_bytes()
    assert setup.controller_config_file.stat().st_mode & 0o777 == 0o640
    assert os.getxattr(setup.controller_config_file, "user.meercata-test") == b"preserve"
    assert s._directory(s.ids.store.load(value["transaction_id"])).stat().st_mode & 0o777 == 0o700


@pytest.mark.parametrize("acl", ["existing-file", "inherited-directory"])
def test_atomic_replacement_preserves_original_acl_without_adding_inherited_permissions(setup, acl):
    executable = shutil.which("setfacl")
    if executable is None:
        pytest.skip("POSIX ACL fixture needs setfacl")
    if acl == "existing-file":
        subprocess.run([executable, "-m", "u:65534:r", str(setup.controller_config_file)], check=True)
    else:
        subprocess.run([executable, "-m", "d:u:65534:r", str(setup.config_dir)], check=True)
    original = {key: os.getxattr(setup.controller_config_file, key)
                for key in os.listxattr(setup.controller_config_file)}
    s, _ = service(setup)
    assert apply(s)["state"] == "COMMITTED"
    actual = {key: os.getxattr(setup.controller_config_file, key)
              for key in os.listxattr(setup.controller_config_file)}
    assert actual == original


def test_running_sensor_stops_updates_and_restarts_on_target(setup):
    s, backend = service(setup, True)
    assert s.plan("wlan0")["restart_required"]
    value = apply(s)
    assert value["state"] == "COMMITTED"
    assert backend.actions == ["stop", "start"]
    assert value["artefacts"]["verified"]["interface"] == "wlan0"
    assert s.ids.transactions()["transactions"][0]["operation"] == "ids.configure-interface"


def test_unchanged_selection_is_idempotent_without_restart(setup):
    s, backend = service(setup, True)
    assert not s.plan("eth0")["changed"]
    assert apply(s, "eth0")["state"] == "COMMITTED"
    assert backend.actions == []
    assert setup.controller_config_file.read_bytes() == TOML
    assert setup.suricata_config_file.read_bytes() == YAML


def test_target_down_refuses_running_switch_but_allows_stopped_configuration(setup):
    s, backend = service(setup, True)
    s.interfaces = lambda name: {"name": name, "ifindex": 3, "state": "down", "kind": "ethernet"}
    with pytest.raises(IdsOperationError, match="bring the target"):
        s.plan("wlan0")
    backend.runtime = backend.value(False)
    assert apply(s)["state"] == "COMMITTED"
    assert backend.actions == []


@pytest.mark.parametrize("drift", ["controller", "suricata", "runtime", "interface"])
def test_stale_preview_refuses_without_overwriting_external_changes(setup, drift):
    s, backend = service(setup)
    token = s.plan("wlan0")["plan_sha256"]
    if drift in s.files:
        with s.files[drift].open("ab") as stream:
            stream.write(b"# admin edit\n")
    elif drift == "runtime":
        backend.runtime = backend.value(True)
    else:
        s.interfaces = lambda name: {"name": name, "ifindex": 99, "state": "up", "kind": "ethernet"}
    before = {key: path.read_bytes() for key, path in s.files.items()}
    with pytest.raises(TransactionFailed, match="preview is stale"):
        s.apply("wlan0", token)
    assert {key: path.read_bytes() for key, path in s.files.items()} == before
    assert not backend.actions


def test_validation_failure_keeps_running_sensor_and_configuration(setup):
    s, backend = service(setup, True)
    backend.bad_validation = True
    with pytest.raises(TransactionFailed, match="strict validation failed"):
        apply(s)
    assert backend.actions == []
    assert setup.controller_config_file.read_bytes() == TOML
    assert setup.suricata_config_file.read_bytes() == YAML
    assert s.ids._records()[0].state == TransactionState.ROLLED_BACK


def test_failed_new_interface_verification_restores_files_and_prior_running_capture(setup):
    s, backend = service(setup, True)
    backend.bad_target = True
    with pytest.raises(TransactionFailed, match="new interface verification failed"):
        apply(s)
    assert backend.actions == ["stop", "start", "stop", "start"]
    assert backend.runtime["ActiveState"] == "active"
    assert setup.controller_config_file.read_bytes() == TOML
    assert setup.suricata_config_file.read_bytes() == YAML
    assert s.ids._records()[0].state == TransactionState.ROLLED_BACK


def test_failure_between_two_replacements_restores_both_files(setup, monkeypatch):
    from meercata import privileged_interface as module
    original = module._replace
    calls = []

    def fail_second(*args):
        calls.append(args[0])
        if len(calls) == 2:
            raise OSError("simulated write failure")
        return original(*args)

    monkeypatch.setattr(module, "_replace", fail_second)
    s, backend = service(setup, True)
    with pytest.raises(TransactionFailed, match="write failure"):
        apply(s)
    assert setup.controller_config_file.read_bytes() == TOML
    assert setup.suricata_config_file.read_bytes() == YAML
    assert backend.actions == ["stop", "start"]


@pytest.mark.parametrize("state", [TransactionState.LOCKED, TransactionState.SNAPSHOTTED,
    TransactionState.STAGED, TransactionState.VALIDATED, TransactionState.APPLIED,
    TransactionState.VERIFIED, TransactionState.COMMITTED])
@pytest.mark.parametrize("active", [False, True])
def test_recovery_at_each_durable_boundary(setup, state, active, monkeypatch):
    def crash(record):
        if record.state == state:
            raise PowerLoss()

    ids = PrivilegedIdsService(setup, transition_hook=crash)
    s, backend = service(setup, active, ids=ids)
    with pytest.raises(PowerLoss):
        apply(s)
    monkeypatch.setattr("meercata.privileged_interface.InterfaceBackend", lambda paths: backend)
    recovery = PrivilegedIdsService(setup)
    record = recovery._records()[0]
    value = recovery.recover(record.transaction_id)
    assert value["state"] == ("COMMITTED" if state == TransactionState.COMMITTED else "ROLLED_BACK")
    assert backend.runtime["ActiveState"] == ("active" if active else "inactive")
    if state != TransactionState.COMMITTED:
        assert setup.controller_config_file.read_bytes() == TOML
        assert setup.suricata_config_file.read_bytes() == YAML


def test_external_file_edit_refuses_rollback_and_manual_restore_allows_recovery(setup, monkeypatch):
    def drift(record):
        if record.state == TransactionState.APPLIED:
            setup.controller_config_file.write_bytes(b"# external\n" + TOML)
            raise RuntimeError("external administrator changed configuration")

    s, backend = service(setup, True, ids=PrivilegedIdsService(setup, transition_hook=drift))
    with pytest.raises(TransactionFailed, match="external configuration edit"):
        apply(s)
    assert setup.controller_config_file.read_bytes().startswith(b"# external")
    assert backend.actions == ["stop", "start"]
    record = s.ids._records()[0]
    assert record.state == TransactionState.RECOVERY_FAILED
    setup.controller_config_file.write_bytes(TOML)
    setup.suricata_config_file.write_bytes(YAML)
    monkeypatch.setattr("meercata.privileged_interface.InterfaceBackend", lambda paths: backend)
    assert PrivilegedIdsService(setup).recover(record.transaction_id)["state"] == "ROLLED_BACK"


@pytest.mark.parametrize("link", ["symlink", "hardlink", "parent"])
def test_linked_configuration_is_refused(setup, link):
    original = setup.controller_config_file.with_name("original")
    if link == "parent":
        root = setup.config_dir.with_name("real-meercata")
        setup.config_dir.rename(root)
        setup.config_dir.symlink_to(root, target_is_directory=True)
    else:
        setup.controller_config_file.rename(original)
        if link == "symlink":
            setup.controller_config_file.symlink_to(original)
        else:
            setup.controller_config_file.hardlink_to(original)
    s, backend = service(setup)
    with pytest.raises((OSError, IdsOperationError)):
        s.plan("wlan0")
    assert not backend.actions


def test_controller_lock_refuses_mutation(setup):
    s, backend = service(setup)
    token = s.plan("wlan0")["plan_sha256"]
    lock = ControllerLock(setup.controller_lock_file)
    lock.acquire("another-controller")
    with lock, pytest.raises(LockHeldError):
        s.apply("wlan0", token)
    assert not backend.actions
    assert setup.controller_config_file.read_bytes() == TOML


def test_cli_requires_preview_digest_and_apply_together(setup):
    errors = io.StringIO()
    assert main(["ids", "configure-interface", "wlan0", "--apply"], paths=setup, stderr=errors) == 3
    assert "--apply and --plan" in errors.getvalue()
    assert not setup.privileged_state_dir.exists()


def test_unsealed_service_change_requires_manual_restore_before_recovery(setup, monkeypatch):
    def crash(record):
        if record.state == TransactionState.APPLIED:
            raise PowerLoss()

    s, backend = service(setup, True, ids=PrivilegedIdsService(setup, transition_hook=crash))
    with pytest.raises(PowerLoss):
        apply(s)
    record = s.ids._records()[0]
    receipt = json.loads(s._receipt_path(record).read_text())
    receipt["phase"] = "started-intent"
    s._receipt_path(record).write_text(json.dumps(receipt))
    monkeypatch.setattr("meercata.privileged_interface.InterfaceBackend", lambda paths: backend)
    recovery = PrivilegedIdsService(setup)
    with pytest.raises(TransactionFailed, match="unsealed"):
        recovery.recover(record.transaction_id)
    assert backend.actions == ["stop", "start"]
    setup.controller_config_file.write_bytes(TOML)
    setup.suricata_config_file.write_bytes(YAML)
    assert recovery.recover(record.transaction_id)["state"] == "ROLLED_BACK"


def test_foreign_sensor_start_during_file_write_is_not_claimed_or_stopped(setup, monkeypatch):
    from meercata import privileged_interface as module
    original = module._replace
    calls = []

    def drift(*args):
        original(*args)
        calls.append(args[0])
        if len(calls) == 2:
            backend.runtime = backend.value(True)

    s, backend = service(setup, True)
    monkeypatch.setattr(module, "_replace", drift)
    with pytest.raises(TransactionFailed, match="runtime"):
        apply(s)
    assert backend.actions == ["stop"]
    assert backend.runtime["ActiveState"] == "active"
    assert s.ids._records()[0].state == TransactionState.RECOVERY_FAILED


def test_incomplete_interface_transaction_blocks_further_lifecycle_changes(setup):
    def crash(record):
        if record.state == TransactionState.VALIDATED:
            raise PowerLoss()

    s, _ = service(setup, ids=PrivilegedIdsService(setup, transition_hook=crash))
    with pytest.raises(PowerLoss):
        apply(s)
    with pytest.raises(IdsOperationError, match="explicit recovery"):
        PrivilegedIdsService(setup).start()
    with pytest.raises(IdsOperationError, match="explicit recovery"):
        apply(s)


def test_cli_interface_preview_and_apply_route_without_shell(setup):
    calls = []
    s, _ = service(setup)
    plan = s.plan("wlan0")

    class Client:
        def configure_interface(self, name, token):
            calls.append((name, token))
            return plan if token is None else {"state": "COMMITTED"}

    output = io.StringIO()
    assert main(["ids", "configure-interface", "wlan0", "--json"], paths=setup,
                stdout=output, ids_factory=lambda p: Client()) == 0
    assert json.loads(output.getvalue())["plan_sha256"] == plan["plan_sha256"]
    assert main(["ids", "configure-interface", "wlan0", "--apply", "--plan", plan["plan_sha256"]],
                paths=setup, stdout=io.StringIO(), ids_factory=lambda p: Client()) == 0
    assert calls == [("wlan0", None), ("wlan0", plan["plan_sha256"])]


def test_existing_forwarding_checkpoint_is_preserved_and_handoff_is_visible(setup):
    checkpoint = setup.state_dir / "alerts/checkpoint.json"
    checkpoint.parent.mkdir(parents=True)
    checkpoint.write_text('{"interface":"eth0","pending":"preserve"}\n')
    original = checkpoint.read_bytes()
    s, _ = service(setup)
    assert "resync --acknowledge-gap" in s.plan("wlan0")["warnings"][0]
    assert apply(s)["state"] == "COMMITTED"
    assert checkpoint.read_bytes() == original


def test_new_checkpoint_after_preview_requires_another_review(setup):
    s, backend = service(setup)
    token = s.plan("wlan0")["plan_sha256"]
    checkpoint = setup.state_dir / "alerts/checkpoint.json"
    checkpoint.parent.mkdir(parents=True)
    checkpoint.write_text('{}\n')
    with pytest.raises(TransactionFailed, match="preview is stale"):
        s.apply("wlan0", token)
    assert not backend.actions


def test_failed_stop_restores_prior_running_state(setup):
    s, backend = service(setup, True)
    original = backend.change
    failed = []

    def change(action, unit):
        original(action, unit)
        if action == "stop" and not failed:
            failed.append(True)
            raise IdsOperationError("stop command failed after stopping")

    backend.change = change
    with pytest.raises(TransactionFailed, match="stop command failed"):
        apply(s)
    assert backend.actions == ["stop", "start"]
    assert setup.controller_config_file.read_bytes() == TOML
    assert setup.suricata_config_file.read_bytes() == YAML
    assert backend.runtime["ActiveState"] == "active"


@pytest.mark.parametrize("operation,args", [("ids.interface-plan", ["wlan0"]),
    ("ids.interface-apply", ["wlan0", "a" * 64]), ("ids.interface-auto-plan", []),
    ("ids.interface-auto-apply", ["a" * 64])])
def test_fixed_helper_routes_interface_operations(setup, operation, args):
    from meercata import privileged_helper
    from types import SimpleNamespace
    calls = []
    fake = SimpleNamespace(interface_plan=lambda *a: calls.append(a) or {"status": "preview"},
                           interface_apply=lambda *a: calls.append(a) or {"state": "COMMITTED"})
    output = io.StringIO()
    assert privileged_helper.main([operation, *args], paths=setup, stdout=output,
                                  service_factory=lambda p: fake) == 0
    expected = (None, *args) if "auto" in operation else tuple(args)
    assert calls == [expected]
    assert json.loads(output.getvalue())["operation"] == operation


def auto_detector(s, state):
    def detect(**kwargs):
        name = state[0]
        return {"status": "detected", "interface": name, "target": s.interfaces(name),
                "routes": [{"family": "ipv4", "status": "route", "interface": name}],
                "uid": kwargs["uid"], "reason": f"OS routing selects {name}"}
    return detect


def test_auto_detect_fixes_both_missing_old_interface_settings(setup):
    setup.controller_config_file.write_bytes(TOML.replace(b"eth0", b"eth1"))
    setup.suricata_config_file.write_bytes(YAML.replace(b"eth0", b"eth1"))
    s, backend = service(setup)
    s.detector = auto_detector(s, ["wlan0"])
    plan = s.plan(None)
    assert plan["selection"] == "auto" and plan["interface"] == "wlan0"
    assert plan["previous_suricata_interface"] == "eth1"
    assert s.apply(None, plan["plan_sha256"])["state"] == "COMMITTED"
    assert b'interface: "wlan0"' in setup.suricata_config_file.read_bytes()
    assert b'interface = "wlan0"' in setup.controller_config_file.read_bytes()
    assert not backend.actions


def test_auto_change_restarts_running_sensor_and_rechecks_os_connection(setup):
    s, backend = service(setup, True)
    s.detector = auto_detector(s, ["wlan0"])
    plan = s.plan(None)
    assert s.apply(None, plan["plan_sha256"])["state"] == "COMMITTED"
    assert backend.actions == ["stop", "start"]


@pytest.mark.parametrize("phase", ["preview", "validation", "stop"])
def test_os_connection_change_cannot_apply_a_stale_auto_selection(setup, phase):
    s, backend = service(setup, True)
    state = ["wlan0"]
    s.detector = auto_detector(s, state)
    plan = s.plan(None)
    if phase == "preview":
        state[0] = "eth0"
    elif phase == "validation":
        original = backend.validate

        def validate(*args):
            original(*args)
            state[0] = "eth0"

        backend.validate = validate
    else:
        original = backend.change

        def change(action, unit):
            original(action, unit)
            if action == "stop":
                state[0] = "eth0"

        backend.change = change
    with pytest.raises(TransactionFailed, match="stale|OS connection changed"):
        s.apply(None, plan["plan_sha256"])
    assert setup.controller_config_file.read_bytes() == TOML
    assert setup.suricata_config_file.read_bytes() == YAML
    assert backend.actions == (["stop", "start"] if phase == "stop" else [])


def test_unreliable_auto_detection_refuses_without_changing_configuration(setup):
    s, backend = service(setup)
    s.detector = lambda **kwargs: {"status": "ambiguous", "reason": "IPv4 and IPv6 use different interfaces"}
    with pytest.raises(IdsOperationError, match="different interfaces"):
        s.plan(None)
    assert not backend.actions
    assert not setup.privileged_state_dir.exists()


@pytest.mark.parametrize("args", [["--auto"], ["--auto", "--apply", "--plan", "a" * 64]])
def test_cli_auto_selection_routes_without_a_user_interface_name(setup, args):
    calls = []
    from types import SimpleNamespace
    client = SimpleNamespace(configure_interface=lambda *values: calls.append(values) or {"state": "COMMITTED"})
    assert main(["ids", "configure-interface", *args], paths=setup, stdout=io.StringIO(),
                ids_factory=lambda paths: client) == 0
    assert calls == [(None, "a" * 64 if "--apply" in args else None)]


@pytest.mark.parametrize("args", [[], ["eth0", "--auto"]])
def test_cli_requires_exactly_one_explicit_or_automatic_selection(setup, args):
    errors = io.StringIO()
    assert main(["ids", "configure-interface", *args], paths=setup, stderr=errors) == 3
    assert "exactly one" in errors.getvalue()
