"""Guarded, journaled selection of one passive IDS capture interface."""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import stat
import time
import uuid
from pathlib import Path

from meercata.command_runner import CommandDefinition, CommandRunner
from meercata.errors import IdsOperationError
from meercata.health import _suricata_processes
from meercata.health_config import load_health_config
from meercata.ids_engine import IDS_UNIT
from meercata.models import TransactionState
from meercata.network_interfaces import (PLAN_DIGEST, edit_controller, edit_suricata,
                                         detect_os_connection, interface_details, validate_interface)
from meercata.paths import MeercataPaths
from meercata.privileged_ids import (CONFLICT_UNITS, PROPERTIES, PrivilegedIdsService,
                                    identity, running, stopped)
from meercata.privileged_nftables import NftablesCommandBackend
from meercata.privileged_rules import _atomic_json_write, _read_json
from meercata.privileged_socket import _require_production_socket_trust
from meercata.suricata_socket import SuricataSocketClient
from meercata.transaction import TransactionActions

MAX_CONFIG_BYTES = 2 * 1024 * 1024


def _digest(value: bytes) -> str:
    return hashlib.sha256(value).hexdigest()


def _parent(path: Path, production: bool, *, private_store: bool = False) -> int:
    private_root = MeercataPaths.production().privileged_state_dir / "ids"
    state_root = MeercataPaths.production().state_dir
    if production and private_store and (".." in path.parts or not path.is_relative_to(private_root)):
        raise IdsOperationError("private configuration reads must stay inside the fixed IDS transaction store")
    descriptor = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        current = Path("/")
        for part in path.absolute().parts[1:-1]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC,
                            dir_fd=descriptor)
            os.close(descriptor)
            descriptor = child
            current /= part
            info = os.fstat(descriptor)
            # The package's root-owned sticky data parent intentionally lets
            # operators create their own state. Sticky semantics protect its
            # root-owned private child; every private descendant stays 0700.
            shared_data_parent = (private_store and current == state_root
                                  and stat.S_IMODE(info.st_mode) == 0o1770)
            if production and (info.st_uid != 0 or (info.st_mode & 0o022 and not shared_data_parent)):
                raise IdsOperationError("configuration parents must be root-controlled")
            if (production and private_store and current.is_relative_to(private_root.parent)
                    and stat.S_IMODE(info.st_mode) != 0o700):
                raise IdsOperationError("private IDS transaction parents must be root-owned mode 0700")
        return descriptor
    except BaseException:
        os.close(descriptor)
        raise


def _read(path: Path, production: bool, *, private_store: bool = False) -> tuple[bytes, dict]:
    directory = _parent(path, production, private_store=private_store)
    try:
        descriptor = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                             dir_fd=directory)
        try:
            info = os.fstat(descriptor)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1 or
                    info.st_size > MAX_CONFIG_BYTES or
                    (production and (info.st_uid != 0 or info.st_mode & 0o022))):
                raise IdsOperationError("configuration must be a bounded, root-controlled regular file without links")
            with os.fdopen(os.dup(descriptor), "rb") as stream:
                raw = stream.read(MAX_CONFIG_BYTES + 1)
            if len(raw) > MAX_CONFIG_BYTES:
                raise IdsOperationError("configuration exceeds its size bound")
            attrs = {name: base64.b64encode(os.getxattr(descriptor, name)).decode("ascii")
                     for name in os.listxattr(descriptor)}
            if sum(len(key) + len(value) for key, value in attrs.items()) > 64 * 1024:
                raise IdsOperationError("configuration extended attributes exceed their bound")
            after = os.fstat(descriptor)
            if (info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise IdsOperationError("configuration changed while it was read")
            return raw, {"sha256": _digest(raw), "uid": info.st_uid, "gid": info.st_gid,
                         "mode": stat.S_IMODE(info.st_mode), "xattrs": attrs}
        finally:
            os.close(descriptor)
    finally:
        os.close(directory)


def _replace(path: Path, raw: bytes, metadata: dict, production: bool) -> None:
    """Atomic per-file replacement preserving ownership, mode and ACL/xattrs."""
    directory = _parent(path, production)
    name = f".meercata-interface-{uuid.uuid4().hex}"
    descriptor = -1
    try:
        descriptor = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                             0o600, dir_fd=directory)
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            stream.write(raw)
            stream.flush()
        info = os.fstat(descriptor)
        if (info.st_uid, info.st_gid) != (metadata["uid"], metadata["gid"]):
            os.fchown(descriptor, metadata["uid"], metadata["gid"])
        for key in os.listxattr(descriptor):
            if key not in metadata["xattrs"]:
                os.removexattr(descriptor, key)
        os.fchmod(descriptor, metadata["mode"])
        for key, value in metadata["xattrs"].items():
            os.setxattr(descriptor, key, base64.b64decode(value, validate=True))
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        os.replace(name, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            os.unlink(name, dir_fd=directory)
        except FileNotFoundError:
            pass
        os.close(directory)


def _save_private(path: Path, raw: bytes) -> None:
    descriptor = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(os.dup(descriptor), "wb") as stream:
            stream.write(raw)
            stream.flush()
        os.fsync(descriptor)
    finally:
        os.close(descriptor)
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


class InterfaceBackend:
    def __init__(self, paths: MeercataPaths, *, runner_factory=CommandRunner, sleeper=time.sleep):
        self.paths, self.runner_factory, self.sleeper = paths, runner_factory, sleeper

    def _run(self, name, argv, timeout=15):
        value = self.runner_factory({name: CommandDefinition.fixed(argv, timeout_seconds=timeout)}).run(name)
        if not value.succeeded or value.stdout_truncated or value.stderr_truncated:
            raise IdsOperationError(f"interface operation {name} failed")
        return value

    def show(self, unit):
        if unit not in (IDS_UNIT, *CONFLICT_UNITS):
            raise IdsOperationError("interface service is not allowlisted")
        result = self._run("interface.service.show", ("/usr/bin/systemctl", "show", unit,
                           "--no-pager", f"--property={PROPERTIES}"))
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def check(self, unit, runtime):
        for other in (IDS_UNIT, *CONFLICT_UNITS):
            if other != unit and not stopped(self.show(other)):
                raise IdsOperationError("another sensor/IPS service is active or transitioning")
        if NftablesCommandBackend(runner_factory=self.runner_factory).read_table() is not None:
            raise IdsOperationError("an inet meercata firewall table exists; select an interface only in passive IDS mode")
        expected = {int(runtime["MainPID"])} if running(runtime) else set()
        if set(_suricata_processes(Path("/proc"))) != expected:
            raise IdsOperationError("an unmanaged Suricata process is running")
        if running(runtime):
            command = Path(f'/proc/{runtime["MainPID"]}/cmdline').read_bytes().split(b"\0")
            if b"-c" not in command or command[command.index(b"-c") + 1] != os.fsencode(self.paths.suricata_config_file):
                raise IdsOperationError("running sensor does not use the fixed Suricata configuration")
            if unit == "suricata.service" and b"--af-packet" not in command:
                raise IdsOperationError("distribution sensor must use YAML-selected AF_PACKET capture")
            if unit == IDS_UNIT:
                expected = Path("/usr/lib/systemd/system") / IDS_UNIT
                if (runtime.get("Type") != "notify" or runtime.get("DropInPaths")
                        or runtime.get("NeedDaemonReload") != "no"
                        or Path(runtime.get("FragmentPath", "")).resolve() != expected.resolve()):
                    raise IdsOperationError("managed IDS unit overrides or stale unit configuration must be resolved first")
                release = platform.freedesktop_os_release()
                if release.get("ID") != "debian" or release.get("VERSION_ID") != "13" or platform.machine() != "x86_64":
                    raise IdsOperationError("managed IDS restart remains qualified only for Debian 13 x86-64")

    def validate(self, candidate, unit):
        argv = ["/usr/bin/suricata", "-T", "-c", str(candidate), "--init-errors-fatal"]
        if unit == IDS_UNIT:
            argv += ["-S", str(self.paths.suricata_rules_dir / "suricata.rules")]
        self._run("interface.config.validate", tuple(argv), 120)

    def change(self, action, unit):
        if action not in {"start", "stop"} or unit not in {IDS_UNIT, "suricata.service"}:
            raise IdsOperationError("interface service action is not allowlisted")
        self._run("interface.service." + action, ("/usr/bin/systemctl", action, unit), 115)

    def verify(self, unit, interface):
        config = load_health_config(self.paths)
        for attempt in range(30):
            try:
                runtime = self.show(unit)
                if not running(runtime):
                    raise IdsOperationError("sensor did not reach running state")
                _require_production_socket_trust(self.paths, config.socket_path)
                with SuricataSocketClient(config.socket_path, config.thresholds.socket_timeout_seconds) as client:
                    mode = str(client.request("capture-mode"))
                    interfaces = client.request("iface-list")
                    names = interfaces.get("ifaces") if isinstance(interfaces, dict) else interfaces
                    if not mode.startswith("AF_PACKET") or names != [interface]:
                        raise IdsOperationError("sensor did not capture exclusively on the selected interface")
                    client.request("iface-stat", {"iface": interface})
                self.check(unit, runtime)
                return {"capture_mode": mode, "interface": interface}
            except Exception as exc:
                if attempt == 29:
                    raise IdsOperationError("restarted sensor interface verification failed") from exc
                self.sleeper(0.5)


class InterfaceConfiguration:
    def __init__(self, paths: MeercataPaths, *, backend=None, interfaces=interface_details,
                 detector=detect_os_connection, ids=None):
        self.paths, self.production = paths, paths == MeercataPaths.production()
        if self.production and os.geteuid() != 0:
            raise IdsOperationError("interface configuration requires the installed root helper")
        self.ids = ids or PrivilegedIdsService(paths)
        self.backend = backend or InterfaceBackend(paths)
        self.interfaces = interfaces
        self.detector = detector
        self.files = {"controller": paths.controller_config_file, "suricata": paths.suricata_config_file}

    def _input(self, interface):
        automatic = interface is None
        detection = self._detect() if automatic else None
        if automatic:
            interface = detection["interface"]
        validate_interface(interface)
        if self.production:
            from meercata.debian_lifecycle import _load_installed_manifest, _verify_installed_payload
            _verify_installed_payload(_load_installed_manifest(), require_root_owner=True)
        raw, metadata = {}, {}
        for name, path in self.files.items():
            raw[name], metadata[name] = _read(path, self.production)
        config = load_health_config(self.paths)
        if config.mode != "ids" or config.systemd_unit not in {IDS_UNIT, "suricata.service"}:
            raise IdsOperationError("capture interface selection requires a configured passive IDS service")
        target = self.interfaces(interface)
        runtime = self.backend.show(config.systemd_unit)
        if runtime.get("LoadState") != "loaded" or not (running(runtime) or stopped(runtime)):
            raise IdsOperationError("configured sensor service is unavailable or transitioning")
        self.backend.check(config.systemd_unit, runtime)
        candidate_yaml, previous_yaml_interface = edit_suricata(raw["suricata"], interface)
        candidate = {"suricata": candidate_yaml, "controller": edit_controller(raw["controller"], interface)}
        changed = any(raw[key] != candidate[key] for key in raw)
        if changed and running(runtime) and target["state"] != "up":
            raise IdsOperationError("bring the target interface up before switching a running IDS, or stop the sensor first")
        token_input = {"interface": target, "files": metadata, "unit": config.systemd_unit,
                       "runtime": runtime, "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}
        checkpoint = self.paths.state_dir / "alerts" / "checkpoint.json"
        checkpoint_present = checkpoint.exists() or checkpoint.is_symlink()
        token_input["forwarding_checkpoint_present"] = checkpoint_present
        token_input["detected_connection"] = detection
        token = _digest(json.dumps(token_input, sort_keys=True, separators=(",", ":")).encode())
        plan = {"schema_version": 1, "status": "preview", "plan_sha256": token,
                "selection": "auto" if automatic else "explicit", "detected_connection": detection,
                "interface": interface, "target": target, "previous_interface": config.interface,
                "previous_suricata_interface": previous_yaml_interface, "unit": config.systemd_unit,
                "restart_required": changed and running(runtime), "changed": changed,
                "warnings": (["Alert delivery has an existing checkpoint. Changing its interface requires an explicit "
                              "alert-delivery resync --acknowledge-gap after reviewing outstanding source data; "
                              "queued events are preserved."
                              ] if checkpoint_present and config.interface != interface else []),
                "files": {key: {"before_sha256": metadata[key]["sha256"], "after_sha256": _digest(candidate[key])}
                          for key in raw}}
        return plan, raw, metadata, candidate, token_input

    def plan(self, interface):
        return self._input(interface)[0]

    def apply(self, interface, plan_sha256):
        if interface is not None:
            validate_interface(interface)
        if not isinstance(plan_sha256, str) or not PLAN_DIGEST.fullmatch(plan_sha256):
            raise IdsOperationError("a fresh interface preview digest is required")
        self.ids._prepare()
        self.ids.control_lock.acquire("ids.configure-interface")
        with self.ids.control_lock:
            if any(not record.state.terminal or record.state == TransactionState.RECOVERY_FAILED
                   for record in self.ids._records()):
                raise IdsOperationError("an IDS transaction needs explicit recovery before interface configuration")
            actions = TransactionActions(snapshot=self._snapshot, stage=self._stage, validate=self._validate,
                                         apply=self._apply, verify=self._verify, rollback=self.rollback)
            return self.ids.engine.execute("ids.configure-interface", actions, actor=self.ids.actor,
                redacted_arguments={"interface": interface, "plan_sha256": plan_sha256}).to_dict()

    def _directory(self, record):
        return self.ids.private / (record.transaction_id + ".interface")

    def _detect(self):
        value = self.detector(uid=self.ids.actor.uid)
        if value.get("status") != "detected":
            raise IdsOperationError(value.get("reason", "OS connection detection is unavailable"))
        validate_interface(value["interface"])
        return value

    def _assert_detected_connection(self, record):
        plan = record.artefacts["snapshotted"]["plan"]
        if plan.get("selection") == "auto" and self._detect() != plan["detected_connection"]:
            raise IdsOperationError("OS connection changed; review a fresh automatic interface preview")

    def _snapshot(self, record):
        plan, raw, metadata, candidate, token_input = self._input(record.redacted_arguments["interface"])
        if plan["plan_sha256"] != record.redacted_arguments["plan_sha256"]:
            raise IdsOperationError("interface preview is stale; review a new preview before applying")
        directory = self._directory(record)
        directory.mkdir(mode=0o700)
        parent = os.open(self.ids.private, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        for key in raw:
            _save_private(directory / (key + ".before"), raw[key])
            _save_private(directory / (key + ".after"), candidate[key])
        return {"plan": plan, "metadata": metadata, "runtime": token_input["runtime"],
                "boot_id": token_input["boot_id"]}

    def _payload(self, record, key, version):
        raw, _ = _read(self._directory(record) / (key + "." + version), self.production, private_store=True)
        expected = record.artefacts["snapshotted"]["plan"]["files"][key][version + "_sha256"]
        if _digest(raw) != expected:
            raise IdsOperationError("saved interface configuration changed")
        return raw

    def _assert_files(self, record, version):
        snapshot = record.artefacts["snapshotted"]
        for key, path in self.files.items():
            _, actual = _read(path, self.production)
            expected = {**snapshot["metadata"][key],
                        "sha256": snapshot["plan"]["files"][key][version + "_sha256"]}
            if actual != expected:
                raise IdsOperationError("configuration changed outside this interface transaction")

    def _stage(self, record):
        self._assert_files(record, "before")
        return {"backups": "root-private", "files": 2}

    def _validate(self, record):
        self._assert_files(record, "before")
        plan = record.artefacts["snapshotted"]["plan"]
        self._payload(record, "controller", "after")
        self._payload(record, "suricata", "after")
        self.backend.validate(self._directory(record) / "suricata.after", plan["unit"])
        return {"status": "strict-configuration-valid"}

    def _receipt_path(self, record):
        return self._directory(record) / "receipt.json"

    def _receipt(self, record, phase, runtime):
        _atomic_json_write(self._receipt_path(record),
                           {"phase": phase, "runtime": runtime}, self._directory(record), mode=0o600)

    def _change(self, record, action, phase):
        unit = record.artefacts["snapshotted"]["plan"]["unit"]
        current = self._owned_runtime(record)
        if not (running(current) if action == "stop" else stopped(current)):
            raise IdsOperationError("sensor state changed before interface service action")
        self._receipt(record, phase + "-intent", current)
        try:
            self.backend.change(action, unit)
        finally:
            self._receipt(record, phase, self.backend.show(unit))

    def _owned_runtime(self, record):
        unit = record.artefacts["snapshotted"]["plan"]["unit"]
        current = self.backend.show(unit)
        receipt = _read_json(self._receipt_path(record), "interface service receipt")
        if identity(current) != identity(receipt["runtime"]):
            raise IdsOperationError("sensor runtime changed outside this interface transaction")
        return current

    def _apply(self, record):
        snapshot = record.artefacts["snapshotted"]
        plan = snapshot["plan"]
        self._assert_detected_connection(record)
        self._assert_files(record, "before")
        current = self.backend.show(plan["unit"])
        if identity(current) != identity(snapshot["runtime"]) or running(current) != running(snapshot["runtime"]):
            raise IdsOperationError("sensor state changed since interface preview")
        target = self.interfaces(plan["interface"])
        if target != plan["target"]:
            raise IdsOperationError("target interface changed since preview")
        self.backend.check(plan["unit"], current)
        if not plan["changed"]:
            return {"changed": False, "restarted": False}
        self._receipt(record, "prepared", current)
        if running(current):
            self._change(record, "stop", "stopped")
        if not stopped(self.backend.show(plan["unit"])):
            raise IdsOperationError("sensor must stop before interface configuration is written")
        self._assert_detected_connection(record)
        self._assert_files(record, "before")
        for key, path in self.files.items():
            if _read(path, self.production)[1] != snapshot["metadata"][key]:
                raise IdsOperationError("configuration changed before atomic replacement")
            _replace(path, self._payload(record, key, "after"), snapshot["metadata"][key], self.production)
        self._assert_files(record, "after")
        self._receipt(record, "files-written", self._owned_runtime(record))
        if plan["restart_required"]:
            self._assert_detected_connection(record)
            self._change(record, "start", "started")
        return {"changed": True, "restarted": plan["restart_required"]}

    def _verify(self, record):
        plan = record.artefacts["snapshotted"]["plan"]
        self._assert_detected_connection(record)
        self._assert_files(record, "after")
        if plan["restart_required"]:
            receipt = _read_json(self._receipt_path(record), "interface service receipt")
            current = self.backend.show(plan["unit"])
            if identity(current) != identity(receipt["runtime"]):
                raise IdsOperationError("sensor runtime changed before interface verification")
            result = self.backend.verify(plan["unit"], plan["interface"])
            if identity(self.backend.show(plan["unit"])) != identity(receipt["runtime"]):
                raise IdsOperationError("sensor runtime changed during interface verification")
            self._assert_detected_connection(record)
            return result
        if not plan["changed"] and running(self.backend.show(plan["unit"])):
            return self.backend.verify(plan["unit"], plan["interface"])
        if not stopped(self.backend.show(plan["unit"])):
            raise IdsOperationError("stopped sensor was started outside the interface transaction")
        return {"interface": plan["interface"], "status": "configured-sensor-stopped"}

    def rollback(self, record):
        snapshot = record.artefacts.get("snapshotted")
        if snapshot is None or not self._receipt_path(record).exists():
            return {"changed": False, "reason": "configuration_not_applied"}
        plan = snapshot["plan"]
        current = self.backend.show(plan["unit"])
        receipt = _read_json(self._receipt_path(record), "interface service receipt")
        original = {}
        for key, path in self.files.items():
            raw, actual = _read(path, self.production)
            before = snapshot["metadata"][key]
            after = {**before, "sha256": plan["files"][key]["after_sha256"]}
            if actual not in (before, after):
                raise IdsOperationError("external configuration edit prevents automatic interface rollback")
            original[key] = raw == self._payload(record, key, "before")
        restored_state = running(current) if running(snapshot["runtime"]) else stopped(current)
        if all(original.values()) and restored_state:
            return {"changed": False, "reason": "already_restored"}
        if (snapshot["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip()
                or receipt["phase"].endswith("-intent")
                or identity(current) != identity(receipt["runtime"])):
            raise IdsOperationError("unsealed or changed sensor runtime requires manual restoration before ids recover")
        if running(current):
            self._change(record, "stop", "rollback-stopped")
        if not stopped(self.backend.show(plan["unit"])):
            raise IdsOperationError("sensor must stop before interface rollback")
        for key, path in self.files.items():
            _, actual = _read(path, self.production)
            before = snapshot["metadata"][key]
            after = {**before, "sha256": plan["files"][key]["after_sha256"]}
            if actual not in (before, after):
                raise IdsOperationError("external configuration edit prevents interface restoration")
            _replace(path, self._payload(record, key, "before"), snapshot["metadata"][key], self.production)
        self._assert_files(record, "before")
        self._receipt(record, "rollback-files-restored", self._owned_runtime(record))
        if running(snapshot["runtime"]):
            self._change(record, "start", "restored")
            self.backend.verify(plan["unit"], plan["previous_suricata_interface"])
        return {"changed": True, "interface": plan["previous_interface"], "running": running(snapshot["runtime"])}
