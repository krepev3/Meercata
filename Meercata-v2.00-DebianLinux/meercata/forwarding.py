"""Operator controls for the installed IDS alert timer and its unprivileged worker."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from typing import TextIO
from urllib.parse import urlsplit

from meercata import pairing
from meercata.errors import MeercataError, MonitorDeliveryError
from meercata.locking import ControllerLock
from meercata.monitor_delivery import _read_token
from meercata.paths import MeercataPaths

TIMER = "meercata-alert-delivery.timer"
WORKER = "meercata-alert-delivery.service"
_FIELDS = {
    TIMER: "LoadState,ActiveState,SubState,UnitFileState,Triggers,LastTriggerUSec,Job",
    WORKER: ("LoadState,ActiveState,SubState,Type,User,Group,Result,ExecMainStatus,"
             "ExecMainStartTimestampMonotonic,ExecMainExitTimestamp,InvocationID,Job"),
}
_ENV = {"PATH": "/usr/bin:/usr/sbin", "LC_ALL": "C.UTF-8"}


class _WorkerExit(MonitorDeliveryError):
    """A nonzero service result can also mean that older alerts need review."""


def _systemctl(action: str, unit: str) -> str:
    if unit not in _FIELDS or action not in {"show", "start", "stop"} or (action == "stop" and unit != TIMER):
        raise MonitorDeliveryError("Unsupported alert forwarding operation.")
    argv = ["/usr/bin/systemctl", "--no-ask-password", "--no-pager", action, unit]
    if action == "show":
        argv.append("--property=" + _FIELDS[unit])
    try:
        result = subprocess.run(
            argv, stdin=subprocess.DEVNULL, capture_output=True, text=True,
            env=_ENV, cwd="/",
            timeout=90 if action == "start" and unit == WORKER else 10,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise MonitorDeliveryError(
            f"Could not verify {action} for {unit}. Check forwarding status before retrying."
        ) from exc
    if result.returncode:
        if action == "start" and unit == WORKER:
            raise _WorkerExit(
                "The first delivery run failed. The timer was not started. "
                "Check delivery health and the meercata-alert-delivery.service journal."
            )
        raise MonitorDeliveryError(f"Could not {action} {unit}. Check forwarding status.")
    return result.stdout


def _unit(unit: str) -> dict[str, str]:
    fields = dict(line.split("=", 1) for line in _systemctl("show", unit).splitlines() if "=" in line)
    if fields.get("LoadState") != "loaded" or not fields.get("ActiveState") or not fields.get("SubState"):
        raise MonitorDeliveryError(f"Cannot verify the installed unit {unit}.")
    return fields


def _idle(worker: dict[str, str]) -> bool:
    return worker["ActiveState"] in {"inactive", "failed"} and worker.get("Job") == ""


def _last_run(worker: dict[str, str]) -> dict | None:
    """Use only the service's own completed invocation. Never echo journal text."""
    invocation = worker.get("InvocationID", "")
    if not _idle(worker) or not re.fullmatch("[0-9a-f]{32}", invocation):
        return None
    try:
        result = subprocess.run(
            ["/usr/bin/journalctl", "--no-pager", "--output=cat", "--lines=1",
             "_SYSTEMD_UNIT=" + WORKER, "_SYSTEMD_INVOCATION_ID=" + invocation],
            stdin=subprocess.DEVNULL, capture_output=True, cwd="/", env=_ENV, timeout=3,
        )
        if result.returncode or len(result.stdout) > 16384:
            return None
        report = json.loads(result.stdout)
        source, delivery, health = report["collection"], report["delivery"], report["health"]
        if (report["status"] != "alert-delivery-run" or report["schema_version"] != 1
                or str(report["exit_code"]) != worker.get("ExecMainStatus")
                or delivery["status"] != "delivery-complete"
                or health["status"] not in ("healthy", "degraded", "critical", "unknown")):
            return None
        counts = {k: delivery[k] for k in ("attempted", "delivered", "retried", "dead_lettered")}
        counts.update({k: health[k] for k in ("pending", "retrying", "dead_letters")})
        if (any(type(v) is not int or v < 0 for v in counts.values())
                or counts["attempted"] != counts["delivered"] + counts["retried"] + counts["dead_lettered"]):
            return None
        return dict(counts, health=health["status"], collection_ok=(
            source["exit_code"] == 0 and source["status"] in ("collected", "initialized-at-eof")))
    except (OSError, subprocess.TimeoutExpired, ValueError, RecursionError, KeyError, TypeError):
        return None


def _snapshot() -> dict:
    timer, worker = _unit(TIMER), _unit(WORKER)
    active = timer["ActiveState"]
    if active == "active":
        status = "running"
    elif active == "inactive":
        status = "paused" if _idle(worker) else "finishing"
    else:
        status = active
    return {
        "schema_version": 1, "status": status, "timer": timer, "worker": worker,
        "changed": False, "last_run": _last_run(worker),
    }


def _summary(value: dict) -> str:
    timer, worker = value["timer"], value["worker"]
    activity = "idle" if worker["ActiveState"] == "inactive" else worker["ActiveState"]
    result = worker.get("Result", "unknown") if worker.get("ExecMainExitTimestamp") else "no recorded exit"
    lines = [f"Automatic forwarding  {value['status'].upper()}    At boot  {timer.get('UnitFileState', 'unknown')}",
             f"Delivery worker       {activity}    Last result  {result}"]
    run = value["last_run"]
    if run:
        lines.append(f"Last batch            {run['delivered']}/{run['attempted']} delivered    "
                     f"{run['retried']} deferred    {run['dead_lettered']} newly undeliverable")
        lines.append(f"Queue after batch     {run['health'].upper()}    {run['pending']} pending    "
                     f"{run['retrying']} retrying    {run['dead_letters']} dead letters")
        if not run["collection_ok"]:
            lines.append("EVE collection failed. Check the worker journal.")
    return "\n".join(lines)


def _start_worker(previous: dict[str, str], paired: bool) -> dict | None:
    """Require a fresh worker. Only a verified backlog may explain a nonzero exit."""
    try:
        _systemctl("start", WORKER)
    except _WorkerExit:
        worker = _unit(WORKER)
        run = _last_run(worker)
        if (not run or worker.get("InvocationID") == previous.get("InvocationID")
                or worker["ActiveState"] != "failed" or worker.get("Result") != "exit-code"
                or (worker.get("ExecMainStatus"), run["health"]) not in {("1", "degraded"), ("2", "critical")}
                or not run["collection_ok"] or run["retried"] or run["dead_lettered"]
                or not (run["pending"] or run["dead_letters"])
                or not (run["delivered"] or (paired and not run["pending"]))):
            raise
        return run
    completed = _unit(WORKER)
    fresh = any(completed.get(key) not in (None, "", "0", previous.get(key))
                for key in ("InvocationID", "ExecMainStartTimestampMonotonic"))
    if (not fresh or not _idle(completed) or completed["ActiveState"] != "inactive"
            or completed.get("Result") != "success" or completed.get("ExecMainStatus") != "0"):
        raise MonitorDeliveryError("Could not verify a new successful delivery run. Timer left stopped.")
    return None


def menu_summary(paths: MeercataPaths) -> str:
    if paths != MeercataPaths.production():
        return "Automatic forwarding controls require the installed system."
    try:
        return _summary(_snapshot())
    except MeercataError:
        return "Automatic forwarding  UNKNOWN    Choose 8 for details."


def _wait_for_worker() -> None:
    deadline = time.monotonic() + 85
    while not _idle(_unit(WORKER)):
        if time.monotonic() >= deadline:
            raise MonitorDeliveryError(
                "The timer is stopped but the worker may still be sending. "
                "Check forwarding status before changing sensor keys."
            )
        time.sleep(0.5)


def _destination(paths: MeercataPaths) -> tuple[dict, str]:
    interface, config, binding = pairing._configuration(paths)
    target = urlsplit(config.endpoint)
    if target.scheme != "https" or not target.hostname:
        raise MonitorDeliveryError("Configure an HTTPS alert receiver first.")
    info = {"hostname": target.hostname, "interface": interface, "sensor": None}
    # Only SEC//OPS implements the separate, event-free connection test.
    if target.path == pairing.INGEST:
        if os.path.lexists(paths.monitor_delivery_token_dir / pairing.PENDING):
            raise MonitorDeliveryError("A pairing is pending. Complete it under 2 → 9 → 5 → 6 before resuming.")
        token = _read_token(config.token_file, production=True)
        info["sensor"] = pairing.probe(config, token, interface)["sensor"]
    return info, binding


def _confirm(action: str, state: dict, destination: dict | None, stdin: TextIO, stdout: TextIO) -> bool:
    print(_summary(state), file=stdout)
    if action == "pause":
        print("Suricata keeps capturing. The current delivery can finish. "
              "Resume before unread logs rotate away.", file=stdout)
        if state["timer"].get("UnitFileState") == "enabled":
            print("Automatic forwarding will start again at boot.", file=stdout)
        prompt = "Pause automatic forwarding?"
    else:
        identity = destination["sensor"] or "Custom HTTPS receiver (no connection test)"
        print(f"Destination  {destination['hostname']}    Sensor  {identity}    "
              f"Interface  {destination['interface']}", file=stdout)
        print("This sends queued and unread alerts now, then resumes automatic delivery. "
              "Dead letters require separate review.", file=stdout)
        prompt = "Resume forwarding to this receiver?"
    print(f"{prompt} [y/N] ", file=stdout, end="", flush=True)
    return stdin.readline().strip().lower() in {"y", "yes"}


def _change(paths: MeercataPaths, action: str, yes: bool, stdin: TextIO, stdout: TextIO) -> dict:
    before = _snapshot()
    desired = "paused" if action == "pause" else "running"
    if before["status"] == desired and not before["timer"].get("Job"):
        return dict(before, message=f"Automatic forwarding is already {desired}. No changes made.")
    if before["status"] not in {"paused", "running", "finishing"}:
        raise MonitorDeliveryError("The alert timer is not in a stable state. Check forwarding status.")
    if action == "resume" and before["status"] != "paused":
        raise MonitorDeliveryError("Wait for the current worker to finish before resuming.")
    destination = _destination(paths) if action == "resume" and not yes else None
    if not yes and not _confirm(action, before, destination[0] if destination else None, stdin, stdout):
        return dict(before, message="Cancelled. No changes made.")

    # Never hold the same lock used by pairing and upgrades while waiting for input.
    lock = ControllerLock(paths.controller_lock_file)
    lock.acquire("alert-delivery-" + action)
    with lock:
        current = _snapshot()
        timer = current["timer"]
        if (timer.get("Job") != "" or timer["ActiveState"] != before["timer"]["ActiveState"]
                or timer.get("UnitFileState") != before["timer"].get("UnitFileState")):
            raise MonitorDeliveryError("The timer changed. Check forwarding status and try again.")
        if action == "pause":
            if timer["ActiveState"] == "active":
                _systemctl("stop", TIMER)
            _wait_for_worker()
        else:
            worker = current["worker"]
            if (not _idle(worker) or timer.get("Triggers") != WORKER or worker.get("Type") != "oneshot"
                    or worker.get("User") != "meercata" or worker.get("Group") != "meercata"):
                raise MonitorDeliveryError("Review the alert timer and worker settings before resuming.")
            verified = _destination(paths)
            if destination is not None and verified != destination:
                raise MonitorDeliveryError("The receiver, key or interface changed. Review and try again.")
            destination = verified
            backlog = _start_worker(worker, paired=bool(verified[0]["sensor"]))
            _systemctl("start", TIMER)
        after = _snapshot()
        if (after["status"] != desired or after["timer"].get("UnitFileState") != timer.get("UnitFileState")
                or after["timer"].get("Job") != ""):
            raise MonitorDeliveryError("Could not confirm the requested state. Check forwarding status.")
        after["changed"] = True
        if destination:
            after["destination"] = destination[0]
            after["message"] = "First delivery run succeeded. Automatic forwarding resumed."
            if backlog:
                after["message"] = (f"Automatic forwarding resumed. Delivered {backlog['delivered']} alerts. "
                                    f"Queue health remains {backlog['health']}. Review outstanding alerts.")
        else:
            after["message"] = "Automatic forwarding paused. No delivery worker is running."
        return after


def run_control(paths: MeercataPaths, action: str, *, yes: bool, as_json: bool,
                stdin: TextIO, stdout: TextIO) -> int:
    if paths != MeercataPaths.production():
        raise MonitorDeliveryError("Forwarding controls require the installed system.")
    if action == "forwarding-status":
        value = _snapshot()
    else:
        if action not in {"pause", "resume"} or os.geteuid() != 0:
            raise MonitorDeliveryError("Use a root terminal to pause or resume alert forwarding.")
        if not yes and (as_json or not stdin.isatty() or not stdout.isatty()):
            raise MonitorDeliveryError("Use an interactive root terminal or pass --yes for explicit confirmation.")
        try:
            value = _change(paths, action, yes, stdin, stdout)
        except (OSError, TypeError, ValueError, KeyError) as exc:
            raise MonitorDeliveryError("Review protected alert settings and forwarding status.") from exc
        except KeyboardInterrupt:
            raise MonitorDeliveryError("Interrupted. Check forwarding status before retrying.") from None
    if as_json:
        print(json.dumps(value, sort_keys=True), file=stdout)
    else:
        if value.get("message"):
            print(value["message"], file=stdout)
        print(_summary(value), file=stdout)
        print(f"Last timer trigger    {value['timer'].get('LastTriggerUSec') or 'No recorded trigger'}", file=stdout)
        print(f"Last worker exit      {value['worker'].get('ExecMainExitTimestamp') or 'No recorded exit'}", file=stdout)
        if value["worker"]["ActiveState"] == "failed" and not value["last_run"]:
            print("Worker reported an error. Check delivery health and the worker journal.", file=stdout)
        if value["last_run"] and value["last_run"]["dead_letters"]:
            print("Dead letters remain saved for review. Resume does not resend them.", file=stdout)
        if value["status"] == "paused" and value["timer"].get("UnitFileState") == "enabled":
            print("The timer remains enabled at boot.", file=stdout)
        if value["status"] == "running" and value["timer"].get("UnitFileState") == "disabled":
            print("The timer remains disabled at boot.", file=stdout)
    return 0
