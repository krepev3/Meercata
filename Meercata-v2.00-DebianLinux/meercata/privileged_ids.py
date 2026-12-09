"""Root-owned IDS transactions; callers choose only start, stop, or recovery UUID."""
from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import replace
from pathlib import Path

from meercata.audit import AuditLogger
from meercata.command_runner import CommandDefinition, CommandRunner
from meercata.errors import IdsOperationError
from meercata.health import _suricata_processes
from meercata.ids_engine import IDS_LAUNCHER, IDS_UNIT, IdsEngineLauncher, trusted_hash
from meercata.locking import ControllerLock
from meercata.models import Actor, TransactionRecord, TransactionState
from meercata.paths import MeercataPaths, ensure_secure_directory
from meercata.privileged_nftables import NftablesCommandBackend
from meercata.privileged_rules import _atomic_json_write, _read_json, _validate_uuid
from meercata.state_store import StateStore
from meercata.transaction import TransactionActions, TransactionEngine

CONFLICT_UNITS = ("suricata.service", "meercata-ips.target", "meercata-suricata-ips.service",
                  "meercata-ips-activate.service", "meercata-ips-guard.service")
PROPERTIES = ("LoadState,ActiveState,SubState,MainPID,Type,InvocationID,"
              "ActiveEnterTimestampMonotonic,InactiveEnterTimestampMonotonic,"
              "FragmentPath,DropInPaths,NeedDaemonReload")


class IdsBackend:
    def __init__(self, paths: MeercataPaths, *, runner_factory=CommandRunner):
        self.paths, self.runner_factory = paths, runner_factory

    def _run(self, name, argv, timeout=15):
        result = self.runner_factory({name: CommandDefinition.fixed(argv, timeout_seconds=timeout)}).run(name)
        if not result.succeeded or result.stdout_truncated or result.stderr_truncated:
            raise IdsOperationError(f"fixed IDS operation {name} failed")
        return result

    def show(self, unit=IDS_UNIT) -> dict:
        if unit not in (IDS_UNIT, *CONFLICT_UNITS):
            raise IdsOperationError("IDS unit is not allowlisted")
        result = self._run("ids.service.show", ("/usr/bin/systemctl", "show", unit, "--no-pager", f"--property={PROPERTIES}"))
        return dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)

    def change(self, action: str) -> None:
        if action not in {"start", "stop"}:
            raise IdsOperationError("IDS action is not allowlisted")
        self._run(f"ids.service.{action}", ("/usr/bin/systemctl", action, IDS_UNIT), timeout=115)

    def validate_start(self) -> dict:
        return IdsEngineLauncher(self.paths, runner_factory=self.runner_factory).test()

    def check_conflicts(self, current: dict) -> None:
        for unit in CONFLICT_UNITS:
            observed = self.show(unit)
            if observed.get("ActiveState") not in {"inactive", "failed"} or observed.get("MainPID", "0") != "0":
                raise IdsOperationError("another Suricata/IPS service is active or transitioning; stop it explicitly first")
        if NftablesCommandBackend(runner_factory=self.runner_factory).read_table() is not None:
            raise IdsOperationError("an inet meercata firewall table exists; IDS will not alter it")
        expected = {int(current["MainPID"])} if running(current) else set()
        if set(_suricata_processes(Path("/proc"))) != expected:
            raise IdsOperationError("an unmanaged Suricata process exists; IDS will not stop it")

    def health(self) -> dict:
        result = self._run("ids.health", ("/usr/bin/setpriv", "--reuid=meercata", "--regid=meercata", "--init-groups",
                                          "/usr/bin/meercata", "health", "--json"), timeout=40)
        try:
            report = json.loads(result.stdout)
        except ValueError as exc:
            raise IdsOperationError("IDS health returned invalid JSON") from exc
        if report.get("status") != "healthy" or report.get("mode") != "ids" or report.get("exit_code") != 0:
            raise IdsOperationError("IDS service-user health is not healthy")
        return {"status": "healthy", "checks": len(report["checks"]), "exit_code": 0}


def running(value: dict) -> bool:
    return value.get("ActiveState") == "active" and value.get("SubState") == "running" and int(value.get("MainPID", "0")) > 1


def stopped(value: dict) -> bool:
    return value.get("ActiveState") in {"inactive", "failed"} and value.get("MainPID", "0") == "0"


def identity(value: dict) -> dict:
    return {key: value.get(key, "") for key in ("InvocationID", "MainPID", "ActiveEnterTimestampMonotonic", "InactiveEnterTimestampMonotonic")}


class PrivilegedIdsService:
    def __init__(self, paths: MeercataPaths, *, backend=None, audit=None, actor=None, transition_hook=None, sleeper=time.sleep):
        self.paths, self.production = paths, paths == MeercataPaths.production()
        if self.production and os.geteuid() != 0:
            raise IdsOperationError("IDS privileged helper requires effective root")
        self.backend = backend or IdsBackend(paths)
        self.sleeper = sleeper
        self.private = paths.privileged_state_dir / "ids"
        self.store = StateStore(replace(paths, state_dir=self.private))
        self.audit = audit or AuditLogger(paths.privileged_audit_file)
        self.actor = actor or self._caller()
        self.engine = TransactionEngine(store=self.store, audit=self.audit,
            lock=ControllerLock(paths.controller_lock_file), transition_hook=transition_hook)
        self.control_lock = ControllerLock(self.private / "control.lock")

    @classmethod
    def from_paths(cls, paths):
        return cls(paths)

    def _caller(self) -> Actor:
        try:
            uid = int(os.environ.get("SUDO_UID", str(os.getuid()))) if self.production else os.getuid()
            gid = int(os.environ.get("SUDO_GID", str(os.getgid()))) if self.production else os.getgid()
            return Actor(uid, gid, "ids-privileged-helper", os.getpid())
        except ValueError as exc:
            raise IdsOperationError("invalid sudo caller identity") from exc

    def _prepare(self):
        ensure_secure_directory(self.paths.privileged_state_dir, mode=0o700)
        ensure_secure_directory(self.private, mode=0o700)
        ensure_secure_directory(self.paths.privileged_audit_file.parent, mode=0o700)
        if self.production:
            for path in (self.paths.privileged_state_dir, self.private, self.paths.privileged_audit_file.parent):
                metadata = path.lstat()
                if metadata.st_uid != 0 or stat.S_IMODE(metadata.st_mode) != 0o700:
                    raise IdsOperationError("IDS transaction storage must be root-owned mode 0700")

    def _records(self) -> list[TransactionRecord]:
        if not self.store.paths.transactions_dir.exists():
            return []
        files = list(self.store.paths.transactions_dir.glob("*.json"))
        if len(files) > 10000:
            raise IdsOperationError("IDS transaction inventory requires operator retention review")
        return [self.store.load(path.stem) for path in files]

    def transactions(self) -> dict:
        self._prepare()
        records = sorted(self._records(), key=lambda record: record.updated_utc, reverse=True)
        return {"schema_version": 1, "unit": IDS_UNIT,
                "transactions": [{"transaction_id": r.transaction_id, "operation": r.operation,
                                  "state": r.state.value, "updated_utc": r.updated_utc} for r in records[:20]],
                "truncated": len(records) > 20}

    def show(self, transaction_id: str) -> dict:
        _validate_uuid(transaction_id, "IDS transaction ID")
        self._prepare()
        return self.store.load(transaction_id).to_dict()

    def start(self) -> dict:
        return self._execute("start")

    def stop(self) -> dict:
        return self._execute("stop")

    def _execute(self, action: str) -> dict:
        self._prepare()
        self.control_lock.acquire(f"ids.{action}")
        with self.control_lock:
            if any(not r.state.terminal or r.state == TransactionState.RECOVERY_FAILED for r in self._records()):
                raise IdsOperationError("an IDS transaction needs explicit recovery before another start/stop")
            actions = TransactionActions(snapshot=self._snapshot, stage=lambda r: {"unit": IDS_UNIT},
                validate=self._validate, apply=self._apply, verify=self._verify, rollback=self._rollback)
            return self.engine.execute(f"ids.{action}", actions, actor=self.actor,
                                       redacted_arguments={"unit": IDS_UNIT}).to_dict()

    def recover(self, transaction_id: str) -> dict:
        _validate_uuid(transaction_id, "IDS transaction ID")
        self._prepare()
        self.control_lock.acquire(f"ids.recover.{transaction_id}")
        with self.control_lock:
            record = self.store.load(transaction_id)
            rollback = self._rollback
            if record.operation == "ids.configure-interface":
                from meercata.privileged_interface import InterfaceConfiguration
                rollback = InterfaceConfiguration(self.paths, ids=self).rollback
            elif record.operation not in {"ids.start", "ids.stop"}:
                raise IdsOperationError("transaction is not an IDS lifecycle operation")
            if record.state == TransactionState.RECOVERY_FAILED:
                self.audit.record("ids.recovery_retry_requested", actor=self.actor, outcome="requested",
                                  transaction_id=transaction_id, operation="ids.recover")
                self.store.save(record.transitioned(TransactionState.ROLLING_BACK, {"operator_retry": True}))
            return self.engine.recover(transaction_id, rollback, actor=self.actor).to_dict()

    def _files(self, *, missing_ok: bool) -> dict:
        files = (self.paths.controller_config_file, self.paths.suricata_config_file,
                 self.paths.suricata_rules_dir / "suricata.rules")
        return {str(path): trusted_hash(path, production=self.production, missing_ok=missing_ok) for path in files}

    def _unit(self) -> dict:
        value = self.backend.show()
        if value.get("LoadState") != "loaded" or value.get("Type") != "notify":
            raise IdsOperationError("the managed IDS readiness service is not installed")
        if self.production:
            from meercata.debian_lifecycle import _load_installed_manifest, _verify_installed_payload

            _verify_installed_payload(_load_installed_manifest(), require_root_owner=True)
            expected = "/usr/lib/systemd/system/" + IDS_UNIT
            fragment = value.get("FragmentPath", "")
            if Path(fragment).resolve() != Path(expected).resolve() or value.get("DropInPaths") or value.get("NeedDaemonReload") != "no":
                raise IdsOperationError("IDS unit has an override, stale configuration, or unexpected source")
            trusted_hash(Path(expected), production=True)
            trusted_hash(Path(IDS_LAUNCHER), production=True)
        return value

    def _snapshot(self, record) -> dict:
        before = self._unit()
        if not running(before) and not stopped(before):
            raise IdsOperationError("IDS service is transitioning; retry after it settles")
        if record.operation == "ids.start":
            self.backend.check_conflicts(before)
        return {"unit": IDS_UNIT, "running": running(before), "runtime": before,
                "files": self._files(missing_ok=record.operation == "ids.stop"),
                "boot_id": Path("/proc/sys/kernel/random/boot_id").read_text().strip()}

    def _unchanged(self, record) -> dict:
        snapshot = record.artefacts["snapshotted"]
        if self._files(missing_ok=record.operation == "ids.stop") != snapshot["files"]:
            raise IdsOperationError("IDS configuration/rules changed during the transaction")
        return snapshot

    def _validate(self, record) -> dict:
        self._unchanged(record)
        return self.backend.validate_start() if record.operation == "ids.start" else {"status": "stop-only"}

    def _receipt(self, record) -> Path:
        return self.private / f"{record.transaction_id}.service.json"

    def _write_receipt(self, record, value) -> None:
        _atomic_json_write(self._receipt(record), value, self.private, mode=0o600)

    def _apply(self, record) -> dict:
        snapshot = self._unchanged(record)
        before = self._unit()
        if not (stopped(before) and stopped(snapshot["runtime"])) and identity(before) != identity(snapshot["runtime"]):
            raise IdsOperationError("IDS runtime changed after snapshot")
        desired = record.operation == "ids.start"
        if desired:
            self.backend.check_conflicts(before)
        receipt = {"schema_version": 1, "transaction_id": record.transaction_id,
                   "phase": "prepared", "changed": not (running(before) if desired else before.get("ActiveState") == "inactive")}
        self._write_receipt(record, receipt)
        try:
            if receipt["changed"]:
                self.backend.change("start" if desired else "stop")
        finally:
            after = self.backend.show()
            receipt = {**receipt, "phase": "applied", "runtime": after}
            self._write_receipt(record, receipt)
        return receipt

    def _verify(self, record) -> dict:
        self._unchanged(record)
        value = self._unit()
        receipt = _read_json(self._receipt(record), "IDS service receipt")
        if record.operation == "ids.start":
            if identity(value) != identity(receipt["runtime"]):
                raise IdsOperationError("IDS runtime changed before verification")
            if not running(value):
                raise IdsOperationError("IDS did not reach running readiness")
            self.backend.check_conflicts(value)
            return {"status": "running", "unit": IDS_UNIT, "health": self._healthy()}
        if not stopped(value):
            raise IdsOperationError("IDS did not stop")
        return {"status": "stopped", "unit": IDS_UNIT}

    def _healthy(self) -> dict:
        for attempt in range(30):
            try:
                return self.backend.health()
            except IdsOperationError:
                if attempt == 29:
                    raise
                self.sleeper(0.5)

    def _rollback(self, record) -> dict:
        snapshot = record.artefacts.get("snapshotted")
        if snapshot is None:
            return {"changed": False, "reason": "snapshot_not_created"}
        current = self._unit()
        if (running(current) if snapshot["running"] else stopped(current)):
            return {"changed": False, "reason": "already_restored", "running": snapshot["running"]}
        if not self._receipt(record).exists():
            return {"changed": False, "reason": "mutation_not_started"}
        receipt = _read_json(self._receipt(record), "IDS service receipt")
        if receipt.get("transaction_id") != record.transaction_id or receipt.get("phase") != "applied":
            raise IdsOperationError("IDS command outcome was not sealed; restore the prior service state manually before recovery")
        if snapshot["boot_id"] != Path("/proc/sys/kernel/random/boot_id").read_text().strip():
            raise IdsOperationError("guest boot changed; inspect the service before recovery")
        if identity(current) != identity(receipt.get("runtime", {})):
            raise IdsOperationError("IDS runtime changed outside this transaction; refusing rollback")
        self._unchanged(record)
        if snapshot["running"]:
            self.backend.check_conflicts(current)
            self.backend.validate_start()
        self.backend.change("start" if snapshot["running"] else "stop")
        restored = self._unit()
        if not (running(restored) if snapshot["running"] else stopped(restored)):
            raise IdsOperationError("IDS rollback failed to restore the prior service state")
        if snapshot["running"]:
            self._healthy()
        return {"changed": True, "running": snapshot["running"], "unit": IDS_UNIT}
