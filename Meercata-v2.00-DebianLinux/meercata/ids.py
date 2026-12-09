"""Unprivileged IDS status and fixed privileged-helper client."""
from __future__ import annotations

import json
from pathlib import Path

from meercata.command_runner import CommandDefinition, CommandRunner
from meercata.errors import IdsOperationError, MeercataError
from meercata.health_config import load_health_config
from meercata.ids_engine import IDS_UNIT
from meercata.paths import MeercataPaths
from meercata.network_interfaces import PLAN_DIGEST, list_interfaces, validate_interface
from meercata.privileged_client import _parse_helper_result
from meercata.privileged_rules import _validate_uuid


class IdsService:
    def __init__(self, paths: MeercataPaths, *, runner_factory=CommandRunner):
        self.paths, self.runner_factory = paths, runner_factory

    @classmethod
    def from_paths(cls, paths: MeercataPaths):
        return cls(paths)

    def status(self) -> dict:
        definition = CommandDefinition.fixed(("/usr/bin/systemctl", "show", IDS_UNIT, "--no-pager",
            "--property=LoadState,ActiveState,SubState,MainPID,Type,UnitFileState"), timeout_seconds=5)
        try:
            result = self.runner_factory({"ids.status": definition}).run("ids.status")
        except OSError as exc:
            raise IdsOperationError("cannot query the installed IDS service") from exc
        if not result.succeeded or result.stdout_truncated or result.stderr_truncated:
            raise IdsOperationError("cannot query the installed IDS service")
        properties = dict(line.split("=", 1) for line in result.stdout.splitlines() if "=" in line)
        active = properties.get("ActiveState", "unknown")
        if properties.get("LoadState") != "loaded":
            status = "unavailable"
        elif active == "active" and properties.get("SubState") == "running":
            status = "running"
        elif active == "inactive":
            status = "stopped"
        elif active == "failed":
            status = "failed"
        else:
            status = "transitioning"
        try:
            config = load_health_config(self.paths)
            configured = config.mode == "ids" and config.systemd_unit == IDS_UNIT
        except MeercataError:
            configured = False
        return {"schema_version": 1, "unit": IDS_UNIT, "status": status,
                "configured": configured, "service": properties,
                "exit_code": 3 if status == "unavailable" else (2 if status == "failed" else 0)}

    def start(self) -> dict:
        return self._call("ids.start")

    def interfaces(self) -> dict:
        return list_interfaces(self.paths)

    def configure_interface(self, interface: str | None, plan_sha256: str | None = None) -> dict:
        if interface is not None:
            validate_interface(interface)
        if plan_sha256 is not None and not PLAN_DIGEST.fullmatch(plan_sha256):
            raise IdsOperationError("a valid interface preview digest is required")
        operation = "ids.interface-plan" if plan_sha256 is None else "ids.interface-apply"
        if interface is None:
            operation = "ids.interface-auto-plan" if plan_sha256 is None else "ids.interface-auto-apply"
        argv = ("/usr/bin/sudo", "-n", str(self.paths.installed_helper_file), operation)
        if interface is not None:
            argv += (interface,)
        if plan_sha256 is not None:
            argv += (plan_sha256,)
        result = self.runner_factory({operation: CommandDefinition.fixed(argv, timeout_seconds=600)}).run(operation)
        if not result.succeeded:
            message = result.stderr.strip().splitlines()
            if message and message[0].startswith("meercata-helper: "):
                reason = "".join(char for char in message[0][17:1024] if char.isprintable())
                raise IdsOperationError(reason + "; inspect IDS transactions if recovery is required")
            raise IdsOperationError("interface request failed; install the matching Meercata package, check operator permissions, "
                                    "and inspect IDS transactions/the root audit log")
        return _parse_helper_result(result, operation)

    def stop(self) -> dict:
        return self._call("ids.stop")

    def transactions(self) -> dict:
        return self._call("ids.transactions")

    def show(self, transaction_id: str) -> dict:
        return self._call("ids.show", transaction_id)

    def recover(self, transaction_id: str) -> dict:
        return self._call("ids.recover", transaction_id)

    def _call(self, operation: str, transaction_id: str | None = None) -> dict:
        if transaction_id is not None:
            _validate_uuid(transaction_id, "IDS transaction ID")
        argv = ("/usr/bin/sudo", "-n", str(self.paths.installed_helper_file), operation)
        if transaction_id is not None:
            argv += (transaction_id,)
        definition = CommandDefinition.fixed(argv, timeout_seconds=360)
        try:
            result = self.runner_factory({operation: definition}).run(operation)
        except OSError as exc:
            raise IdsOperationError("IDS helper is unavailable; check installation and operator permissions") from exc
        if not result.succeeded:
            raise IdsOperationError("IDS request failed; inspect 'meercata ids transactions' and the root audit log; operator permissions are required")
        return _parse_helper_result(result, operation)
