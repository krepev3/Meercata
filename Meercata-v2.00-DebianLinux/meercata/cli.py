"""CLI-only operator interface for implemented v2 capabilities."""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Callable, Mapping, Protocol, Sequence, TextIO

from meercata import __version__, update_sessions
from meercata.alert_delivery import AlertForwarder
from meercata.connection_info import connection_info, render_connection
from meercata.errors import AlertReadError, HealthConfigurationError, IdsOperationError, MeercataError
from meercata.eve_viewer import MAX_RECENT_ALERTS, follow_eve, format_event, recent_alerts
from meercata.health import HealthService
from meercata.health_config import load_health_config
from meercata.health_models import HealthReport, render_health_report
from meercata.ids import IdsService
from meercata.interface_watch import DEFAULT_INTERVAL, InterfaceWatch, render_observation
from meercata.monitor import MonitorService
from meercata.monitor_delivery import DeliveryOutbox
from meercata.paths import MeercataPaths
from meercata.rule_models import RuleDiff
from meercata.ruleops import RuleOpsService
from meercata.state_store import StateStore


class HealthProvider(Protocol):
    def collect(self) -> HealthReport: ...


class RuleProvider(Protocol):
    def status(self) -> dict[str, object]: ...
    def stage(self) -> dict[str, object]: ...
    def diff(self, candidate_id: str) -> RuleDiff: ...
    def validate(self, candidate_id: str) -> dict[str, object]: ...
    def regress(self, candidate_id: str, pack_id: str) -> dict[str, object]: ...
    def promote(self, candidate_id: str) -> None: ...


class MonitorProvider(Protocol):
    def run(self) -> dict[str, object]: ...
    def status(self) -> dict[str, object]: ...
    def events(self, limit: int) -> list[dict[str, object]]: ...
    def freshness(self) -> dict[str, object]: ...


class DeliveryProvider(Protocol):
    def deliver(self) -> dict[str, object]: ...
    def status(self) -> dict[str, object]: ...
    def dead_letters(self, limit: int) -> list[dict[str, object]]: ...
    def health(self) -> dict[str, object]: ...


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="meercata",
        description="CLI-only transactional Suricata control plane",
        allow_abbrev=False,
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("--update", action="store_true",
                        help="check the signed private repository and offer a confirmed Meercata upgrade")
    commands = parser.add_subparsers(dest="command")
    commands.add_parser("menu", help="open the interactive terminal dashboard")

    paths_parser = commands.add_parser("paths", help="show fixed production paths")
    paths_parser.add_argument("--json", action="store_true", dest="as_json")

    ids_parser = commands.add_parser("ids", help="control the managed passive IDS service")
    ids_commands = ids_parser.add_subparsers(dest="ids_command")
    for name in ("status", "start", "stop", "transactions", "show", "recover"):
        action = ids_commands.add_parser(name)
        if name in {"show", "recover"}:
            action.add_argument("transaction_id")
        action.add_argument("--json", action="store_true", dest="as_json")
    ids_commands.add_parser("interfaces", help="list available capture interfaces").add_argument(
        "--json", action="store_true", dest="as_json")
    watch = ids_commands.add_parser(
        "watch-interface", help="observe OS route changes without changing IDS capture or delivery",
        allow_abbrev=False,
    )
    watch.add_argument("--interval", type=int, default=DEFAULT_INTERVAL, choices=range(1, 11),
                       metavar="SECONDS", help="seconds between observations (1 to 10, default 5)")
    watch.add_argument("--count", type=int, metavar="N", help="stop after N observations (default until Ctrl+C)")
    watch.add_argument("--json", action="store_true", dest="as_json", help="one JSON object per observation")
    interface = ids_commands.add_parser("configure-interface", help="preview or apply a capture-interface change")
    interface.add_argument("interface", nargs="?")
    interface.add_argument("--auto", action="store_true", dest="auto_detect",
                           help="detect the interface selected by OS routing and configure capture for it")
    interface.add_argument("--apply", action="store_true", help="apply the reviewed preview; restart an active sensor")
    interface.add_argument("--plan", help="SHA-256 digest returned by the preview")
    interface.add_argument("--json", action="store_true", dest="as_json")

    health_parser = commands.add_parser("health", help="collect read-only production health")
    health_parser.add_argument("--json", action="store_true", dest="as_json")
    health_parser.add_argument("--watch", action="store_true")
    health_parser.add_argument(
        "--interval",
        type=float,
        help="watch interval in seconds (0.5 to 300; defaults to configuration)",
    )

    alerts_parser = commands.add_parser(
        "alerts", help="inspect recent IDS alerts or follow new alerts and capture statistics"
    )
    alert_mode = alerts_parser.add_mutually_exclusive_group()
    alert_mode.add_argument(
        "--limit", type=_alert_limit, metavar="1..100",
        help="number of recent matching alerts (default: 20; current log only)",
    )
    alert_mode.add_argument(
        "--watch", action="store_true", help="follow new events from EOF; Ctrl+C stops"
    )
    alerts_parser.add_argument(
        "--max-priority", type=int, choices=(1, 2, 3, 4),
        help="include alert priorities P1 through this priority; statistics are unaffected",
    )
    alerts_parser.add_argument(
        "--json", action="store_true", dest="as_json",
        help="history envelope, or one EVE event per line with --watch",
    )

    forwarding = commands.add_parser("alert-delivery", help="forward IDS detections through the durable HTTPS outbox")
    forwarding_commands = forwarding.add_subparsers(dest="forwarding_command", required=True)
    for name in ("collect", "run", "deliver", "status", "health", "dead-letters", "resync", "retry", "connection", "capture-report"):
        action = forwarding_commands.add_parser(name)
        action.add_argument("--json", action="store_true", dest="as_json")
        if name == "dead-letters":
            action.add_argument("--limit", type=_alert_limit, default=20)
        if name == "resync":
            action.add_argument("--acknowledge-gap", action="store_true", required=True,
                                help="acknowledge skipped source data and resume at current EOF")
        if name == "retry":
            action.add_argument("event_id")
        if name == "connection":
            action.add_argument("--show-token", action="store_true",
                                help="explicitly reveal the API key; requires root")

    for name, description in (
        ("forwarding-status", "show the automatic IDS alert schedule, boot setting and worker result"),
        ("pause", "stop automatic alert forwarding and wait for the current delivery"),
        ("resume", "check the receiver, run delivery now and restart automatic forwarding"),
    ):
        control = forwarding_commands.add_parser(name, help=description, allow_abbrev=False)
        control.add_argument("--json", action="store_true", dest="as_json")
        if name != "forwarding-status":
            control.add_argument("--yes", action="store_true", help="confirm without an interactive prompt")
    pair = forwarding_commands.add_parser("pair", help="pair an API key with SEC//OPS in a root terminal", allow_abbrev=False)
    pair.add_argument("action", nargs="?", default="generate", choices=("generate", "configure", "resume", "test"))

    monitor_parser = commands.add_parser(
        "monitor", help="record and inspect durable health transitions"
    )
    monitor_commands = monitor_parser.add_subparsers(dest="monitor_command")
    monitor_run = monitor_commands.add_parser(
        "run", help="collect health and durably record a changed condition"
    )
    monitor_run.add_argument("--json", action="store_true", dest="as_json")
    monitor_status = monitor_commands.add_parser(
        "status", help="show the most recently observed monitor state"
    )
    monitor_status.add_argument("--json", action="store_true", dest="as_json")
    monitor_events = monitor_commands.add_parser(
        "events", help="show the most recent transition events"
    )
    monitor_events.add_argument("--json", action="store_true", dest="as_json")
    monitor_events.add_argument("--limit", type=int, default=20)
    monitor_freshness = monitor_commands.add_parser(
        "freshness", help="verify that scheduled monitor observations are current"
    )
    monitor_freshness.add_argument("--json", action="store_true", dest="as_json")
    monitor_deliver = monitor_commands.add_parser(
        "deliver", help="deliver due transition envelopes from the durable outbox"
    )
    monitor_deliver.add_argument("--json", action="store_true", dest="as_json")
    monitor_delivery_status = monitor_commands.add_parser(
        "delivery-status", help="show bounded outbox and dead-letter counts"
    )
    monitor_delivery_status.add_argument(
        "--json", action="store_true", dest="as_json"
    )
    monitor_delivery_health = monitor_commands.add_parser(
        "delivery-health", help="evaluate bounded outbox and dead-letter pressure"
    )
    monitor_delivery_health.add_argument(
        "--json", action="store_true", dest="as_json"
    )
    monitor_dead_letters = monitor_commands.add_parser(
        "dead-letters", help="inspect bounded undeliverable transition envelopes"
    )
    monitor_dead_letters.add_argument("--json", action="store_true", dest="as_json")
    monitor_dead_letters.add_argument("--limit", type=int, default=20)

    transaction_parser = commands.add_parser(
        "transactions",
        help="inspect durable transaction state",
    )
    transaction_commands = transaction_parser.add_subparsers(dest="transaction_command")
    list_parser = transaction_commands.add_parser("list", help="list transactions")
    list_filter = list_parser.add_mutually_exclusive_group()
    list_filter.add_argument("--incomplete", action="store_true")
    list_filter.add_argument("--recovery-required", action="store_true")
    list_parser.add_argument("--json", action="store_true", dest="as_json")
    show_parser = transaction_commands.add_parser("show", help="show one transaction")
    show_parser.add_argument("transaction_id")
    show_parser.add_argument("--json", action="store_true", dest="as_json")

    rules_parser = commands.add_parser("rules", help="stage and inspect Suricata rules")
    rules_commands = rules_parser.add_subparsers(dest="rules_command")
    rules_status = rules_commands.add_parser("status", help="show active and candidate status")
    rules_status.add_argument("--json", action="store_true", dest="as_json")
    rules_stage = rules_commands.add_parser("stage", help="build an ET/Open candidate")
    rules_stage.add_argument("--json", action="store_true", dest="as_json")
    rules_diff = rules_commands.add_parser("diff", help="compare a candidate with active rules")
    rules_diff.add_argument("candidate_id")
    rules_diff.add_argument("--json", action="store_true", dest="as_json")
    rules_validate = rules_commands.add_parser("validate", help="validate a staged candidate")
    rules_validate.add_argument("candidate_id")
    rules_validate.add_argument("--json", action="store_true", dest="as_json")
    rules_regress = rules_commands.add_parser(
        "regress", help="run an immutable PCAP pack against a validated candidate"
    )
    rules_regress.add_argument("candidate_id")
    rules_regress.add_argument("pack_id")
    rules_regress.add_argument("--json", action="store_true", dest="as_json")
    rules_promote = rules_commands.add_parser(
        "promote", help="promote a validated candidate (privileged helper required)"
    )
    rules_promote.add_argument("candidate_id")
    return parser


def main(
    argv: Sequence[str] | None = None,
    *,
    paths: MeercataPaths | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
    stdin: TextIO | None = None,
    health_factory: Callable[[MeercataPaths], HealthProvider] | None = None,
    monitor_factory: Callable[[MeercataPaths], MonitorProvider] | None = None,
    delivery_factory: Callable[[MeercataPaths], DeliveryProvider] | None = None,
    rules_factory: Callable[[MeercataPaths], RuleProvider] | None = None,
    ids_factory: Callable[[MeercataPaths], IdsService] | None = None,
    sleeper: Callable[[float], None] = update_sessions.watch_sleep,
    watch_iterations: int | None = None,
    on_update_installed: Callable[[], None] | None = None,
) -> int:
    stdout = stdout or sys.stdout
    stderr = stderr or sys.stderr
    stdin = stdin or sys.stdin
    parser = build_parser()
    arguments = parser.parse_args(argv)
    selected_paths = paths or MeercataPaths.production()
    try:
        if arguments.update:
            if list(sys.argv[1:] if argv is None else argv) != ["--update"]:
                print("meercata: use --update by itself", file=stderr)
                return 2
            from meercata.signed_update import run_update

            if selected_paths != MeercataPaths.production():
                print("meercata: updates require the installed system", file=stderr)
                return 3
            return run_update(stdin, stdout, stderr, on_installed=on_update_installed)
        if arguments.command == "menu" or (
            arguments.command is None and stdin.isatty() and stdout.isatty()
        ):
            if not stdin.isatty() or not stdout.isatty():
                print("meercata: menu requires an interactive input and output terminal; "
                      "use --help for scriptable commands", file=stderr)
                return 2
            from meercata.menu import TerminalMenu

            def invoke(menu_args: Sequence[str], out: TextIO, err: TextIO) -> int:
                return main(
                    menu_args, paths=selected_paths, stdout=out, stderr=err,
                    stdin=stdin, health_factory=health_factory,
                    monitor_factory=monitor_factory, delivery_factory=delivery_factory,
                    rules_factory=rules_factory, sleeper=sleeper,
                    ids_factory=ids_factory,
                    watch_iterations=watch_iterations,
                    on_update_installed=menu.update_installed,
                )

            menu = TerminalMenu(selected_paths, invoke, stdin, stdout, stderr)
            return menu.run()
        if arguments.command == "paths":
            return _show_paths(selected_paths, arguments.as_json, stdout)
        if arguments.command == "ids":
            if arguments.ids_command is None:
                ids_parser = build_parser()
                ids_parser.print_help(stdout)
                return 2
            if arguments.ids_command == "watch-interface":
                return _watch_interface(selected_paths, arguments, stdout, stderr, sleeper)
            ids = (ids_factory or IdsService.from_paths)(selected_paths)
            if arguments.ids_command == "configure-interface":
                if bool(arguments.interface) == arguments.auto_detect:
                    raise IdsOperationError("supply an interface name or --auto, using exactly one")
                if bool(arguments.apply) != bool(arguments.plan):
                    raise IdsOperationError("--apply and --plan must be supplied together")
                value = ids.configure_interface(arguments.interface, arguments.plan)
            else:
                method = getattr(ids, arguments.ids_command)
                value = method(arguments.transaction_id) if arguments.ids_command in {"show", "recover"} else method()
            if arguments.as_json:
                print(json.dumps(value, sort_keys=True), file=stdout)
            elif "interfaces" in value:
                print(f"Configured capture interface: {value.get('configured_interface') or 'not configured'}", file=stdout)
                connection = value.get("detected_connection")
                if connection:
                    print(f"OS connection: {connection['interface']}" if connection["status"] == "detected"
                          else f"OS connection: {connection['reason']}", file=stdout)
                for interface in value["interfaces"]:
                    print(f"{'*' if interface['current'] else ' '} {interface['name']}  "
                          f"{interface['state']}  {interface['kind']}"
                          + ("  [OS connection]" if interface.get("os_selected") else ""), file=stdout)
                if not value["interfaces"]:
                    print("No Ethernet-compatible capture interfaces found.", file=stdout)
            elif value.get("status") == "preview":
                print(f"Capture interface: {value['previous_interface']} -> {value['interface']}\n"
                      f"Service: {value['unit']} | restart required: {value['restart_required']}\n"
                      f"Plan SHA-256: {value['plan_sha256']}", file=stdout)
                for warning in value.get("warnings", []):
                    print(warning, file=stdout)
            elif "transactions" in value:
                for transaction in value["transactions"]:
                    print(f"{transaction['transaction_id']} {transaction['state']} {transaction['operation']}", file=stdout)
                if not value["transactions"]:
                    print("No IDS transactions found.", file=stdout)
            else:
                print(f"Meercata IDS: {value.get('status', value.get('state', 'unknown'))} "
                      f"transaction={value.get('transaction_id', '-')}", file=stdout)
            return int(value.get("exit_code", 0))
        if arguments.command == "health":
            return _run_health(
                selected_paths,
                as_json=arguments.as_json,
                watch=arguments.watch,
                interval=arguments.interval,
                stdout=stdout,
                health_factory=health_factory or HealthService.from_paths,
                sleeper=sleeper,
                watch_iterations=watch_iterations,
            )
        if arguments.command == "alerts":
            return _run_alerts(
                selected_paths, as_json=arguments.as_json, watch=arguments.watch,
                limit=arguments.limit if arguments.limit is not None else 20,
                max_priority=arguments.max_priority, stdout=stdout, stderr=stderr,
            )
        if arguments.command == "alert-delivery":
            if arguments.forwarding_command in {"forwarding-status", "pause", "resume"}:
                from meercata.forwarding import run_control
                return run_control(selected_paths, arguments.forwarding_command,
                                   yes=getattr(arguments, "yes", False), as_json=arguments.as_json,
                                   stdin=stdin, stdout=stdout)
            if arguments.forwarding_command == "pair":
                from meercata.pairing import run_pairing
                return run_pairing(selected_paths, arguments.action, stdin, stdout)
            if arguments.forwarding_command == "capture-report":
                from meercata.capture_report import send_capture
                value = send_capture(selected_paths, health_factory or HealthService.from_paths)
                print(json.dumps(value, sort_keys=True), file=stdout)
                return 0
            if arguments.forwarding_command == "connection":
                value = connection_info(selected_paths, show_token=arguments.show_token)
                print(json.dumps(value, sort_keys=True, allow_nan=False) if arguments.as_json
                      else render_connection(value), file=stdout)
                return 0
            forwarder = AlertForwarder(selected_paths)
            action = arguments.forwarding_command
            try:
                if action in {"collect", "run", "status", "resync"}:
                    value = getattr(forwarder, action)()
                elif action == "dead-letters":
                    value = forwarder.outbox.dead_letters(arguments.limit)
                elif action == "retry":
                    value = forwarder.outbox.retry_dead_letter(arguments.event_id)
                else:
                    value = getattr(forwarder.outbox, action)()
            except (OSError, ValueError) as exc:
                raise AlertReadError(f"alert delivery source unavailable: {type(exc).__name__}") from exc
            print(json.dumps(value, sort_keys=True, allow_nan=False) if arguments.as_json
                  else json.dumps(value, indent=2, sort_keys=True, allow_nan=False), file=stdout)
            if isinstance(value, dict):
                if value.get("dead_lettered") or value.get("dead_letters"):
                    return 2
                return int(value.get("exit_code", 3 if value.get("status") == "uninitialized" else 0))
            return 0
        if arguments.command == "monitor":
            if arguments.monitor_command is None:
                parser.print_help(stdout)
                return 2
            monitor = None
            if arguments.monitor_command in {"run", "status", "events", "freshness"}:
                monitor = (monitor_factory or MonitorService.from_paths)(selected_paths)
            if arguments.monitor_command == "run":
                assert monitor is not None
                value = monitor.run()
                _print_monitor(value, arguments.as_json, stdout)
                return int(value["exit_code"])
            if arguments.monitor_command == "status":
                assert monitor is not None
                value = monitor.status()
                _print_monitor(value, arguments.as_json, stdout)
                return 3 if value.get("status") == "uninitialized" else 0
            if arguments.monitor_command == "events":
                assert monitor is not None
                events = monitor.events(arguments.limit)
                if arguments.as_json:
                    print(json.dumps(events, sort_keys=True), file=stdout)
                else:
                    for event in events:
                        print(
                            f"{event['sequence']} {event['generated_utc']} "
                            f"{event['reason']} {event['current']['status']}",
                            file=stdout,
                        )
                return 0
            if arguments.monitor_command == "freshness":
                assert monitor is not None
                value = monitor.freshness()
                _print_monitor(value, arguments.as_json, stdout)
                return int(value["exit_code"])
            delivery = (delivery_factory or DeliveryOutbox.from_paths)(selected_paths)
            if arguments.monitor_command == "deliver":
                value = delivery.deliver()
                _print_delivery(value, arguments.as_json, stdout)
                return 2 if int(value["dead_lettered"]) else 0
            if arguments.monitor_command == "delivery-status":
                value = delivery.status()
                _print_delivery(value, arguments.as_json, stdout)
                return 2 if int(value["dead_letters"]) else 0
            if arguments.monitor_command == "delivery-health":
                value = delivery.health()
                _print_delivery(value, arguments.as_json, stdout)
                return int(value["exit_code"])
            if arguments.monitor_command == "dead-letters":
                values = delivery.dead_letters(arguments.limit)
                if arguments.as_json:
                    print(json.dumps(values, sort_keys=True), file=stdout)
                else:
                    for value in values:
                        print(
                            f"{value['sequence']} {value['event_id']} "
                            f"attempts={value['attempts']} error={value['last_error']}",
                            file=stdout,
                        )
                return 0
        if arguments.command == "transactions":
            if arguments.transaction_command == "list":
                return _list_transactions(
                    StateStore(selected_paths),
                    arguments.incomplete,
                    arguments.recovery_required,
                    arguments.as_json,
                    stdout,
                )
            if arguments.transaction_command == "show":
                return _show_transaction(
                    StateStore(selected_paths),
                    arguments.transaction_id,
                    arguments.as_json,
                    stdout,
                )
        if arguments.command == "rules":
            if arguments.rules_command is None:
                parser.print_help(stdout)
                return 2
            rules = (rules_factory or RuleOpsService.from_paths)(selected_paths)
            if arguments.rules_command == "status":
                return _print_rule_value(rules.status(), arguments.as_json, stdout)
            if arguments.rules_command == "stage":
                return _print_rule_value(rules.stage(), arguments.as_json, stdout)
            if arguments.rules_command == "diff":
                value = rules.diff(arguments.candidate_id)
                return _print_rule_value(value.to_dict(), arguments.as_json, stdout)
            if arguments.rules_command == "validate":
                return _print_rule_value(
                    rules.validate(arguments.candidate_id), arguments.as_json, stdout
                )
            if arguments.rules_command == "regress":
                return _print_rule_value(
                    rules.regress(arguments.candidate_id, arguments.pack_id),
                    arguments.as_json,
                    stdout,
                )
            if arguments.rules_command == "promote":
                rules.promote(arguments.candidate_id)
                return 0
        parser.print_help(stdout)
        return 2
    except MeercataError as exc:
        print(f"meercata: {exc}", file=stderr)
        return 3


def _watch_interface(paths: MeercataPaths, arguments: argparse.Namespace, stdout: TextIO,
                     stderr: TextIO, sleeper: Callable[[float], None]) -> int:
    remaining = arguments.count
    if remaining is not None and remaining < 1:
        print("meercata: --count must be positive", file=stderr)
        return 2
    watch = InterfaceWatch(paths, interval=arguments.interval)
    try:
        if not arguments.as_json:
            print("Observation only. Capture and alert delivery stay unchanged. Ctrl+C stops.",
                  file=stdout, flush=True)
        while True:
            report = watch.sample()
            line = json.dumps(report, sort_keys=True, allow_nan=False) if arguments.as_json else render_observation(report)
            print(line, file=stdout, flush=True)
            if remaining is not None:
                remaining -= 1
                if remaining == 0:
                    return report["exit_code"]
            sleeper(watch.interval)
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0


def _alert_limit(value: str) -> int:
    try:
        limit = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError("alert limit must be an integer from 1 to 100") from None
    if not 1 <= limit <= MAX_RECENT_ALERTS:
        raise argparse.ArgumentTypeError("alert limit must be from 1 to 100")
    return limit


def _run_alerts(
    paths: MeercataPaths, *, as_json: bool, watch: bool, limit: int,
    max_priority: int | None, stdout: TextIO, stderr: TextIO,
) -> int:
    config = load_health_config(paths)
    color = (
        not as_json and getattr(stdout, "isatty", lambda: False)()
        and os.environ.get("TERM", "dumb") != "dumb" and "NO_COLOR" not in os.environ
    )
    try:
        if watch:
            if not as_json:
                print(f"Watching new IDS alerts on {config.interface} and capture statistics. "
                      "Ctrl+C stops.", file=stderr, flush=True)
            for event in follow_eve(config.eve_path):
                line = format_event(event, config.interface, color=color, max_priority=max_priority)
                if line is not None:
                    print(json.dumps(event, sort_keys=True, allow_nan=False) if as_json else line,
                          file=stdout, flush=True)
            return 0
        history = recent_alerts(config.eve_path, config.interface, limit=limit, max_priority=max_priority)
        if as_json:
            print(json.dumps(history, sort_keys=True, allow_nan=False), file=stdout)
            return 0
        print(f"Recent IDS alerts on {config.interface}: {history['count']} matching event(s)",
              file=stdout)
        for event in history["events"]:
            print(format_event(event, config.interface, color=color), file=stdout)
        if not history["events"]:
            print("No matching alerts in the scanned log window.", file=stdout)
        if history["scan_limited"]:
            print(f"Search limited to the final {history['scan_limit_bytes']} bytes of the current EVE log.",
                  file=stderr)
        return 0
    except KeyboardInterrupt:
        return 130
    except BrokenPipeError:
        return 0
    except FileNotFoundError:
        raise AlertReadError("configured EVE log is missing; check that the sensor is writing EVE") from None
    except PermissionError:
        raise AlertReadError("access denied reading EVE; sensor-log read permission is required") from None
    except (OSError, ValueError) as exc:
        raise AlertReadError(f"cannot read configured EVE log safely ({type(exc).__name__})") from exc


def _show_paths(paths: MeercataPaths, as_json: bool, stdout: TextIO) -> int:
    values = {
        "config_dir": str(paths.config_dir),
        "package_dir": str(paths.package_dir),
        "state_dir": str(paths.state_dir),
        "log_dir": str(paths.log_dir),
        "run_dir": str(paths.run_dir),
    }
    if as_json:
        print(json.dumps(values, sort_keys=True), file=stdout)
    else:
        for name, value in values.items():
            print(f"{name}: {value}", file=stdout)
    return 0


def _run_health(
    paths: MeercataPaths,
    *,
    as_json: bool,
    watch: bool,
    interval: float | None,
    stdout: TextIO,
    health_factory: Callable[[MeercataPaths], HealthProvider],
    sleeper: Callable[[float], None],
    watch_iterations: int | None,
) -> int:
    if interval is not None and not 0.5 <= interval <= 300:
        report = HealthReport.configuration_error(
            "health watch interval must be between 0.5 and 300 seconds"
        )
        _print_health(report, as_json, stdout)
        return report.exit_code
    try:
        provider = health_factory(paths)
    except HealthConfigurationError as exc:
        report = HealthReport.configuration_error(str(exc))
        _print_health(report, as_json, stdout)
        return report.exit_code

    configured_interval = (
        provider.collector.config.thresholds.watch_interval_seconds
        if isinstance(provider, HealthService)
        else 5.0
    )
    selected_interval = interval if interval is not None else configured_interval
    iterations = 0
    last_exit = 3
    while True:
        try:
            report = provider.collect()
        except Exception as exc:
            report = HealthReport.configuration_error(
                f"health collection failed: {type(exc).__name__}"
            )
        _print_health(report, as_json, stdout)
        last_exit = report.exit_code
        iterations += 1
        if not watch or (watch_iterations is not None and iterations >= watch_iterations):
            return last_exit
        try:
            sleeper(selected_interval)
        except KeyboardInterrupt:
            return 130


def _print_health(report: HealthReport, as_json: bool, stdout: TextIO) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), sort_keys=True), file=stdout, flush=True)
    else:
        print(render_health_report(report), file=stdout, flush=True)


def _print_monitor(value: Mapping[str, object], as_json: bool, stdout: TextIO) -> None:
    if as_json:
        print(json.dumps(value, sort_keys=True), file=stdout, flush=True)
        return
    status = str(value.get("status", "unknown")).upper()
    sequence = value.get("sequence", "-")
    emitted = value.get("transition_emitted")
    suffix = "" if emitted is None else f" transition={'yes' if emitted else 'no'}"
    print(f"Meercata monitor: {status} sequence={sequence}{suffix}", file=stdout)


def _print_delivery(value: Mapping[str, object], as_json: bool, stdout: TextIO) -> None:
    if as_json:
        print(json.dumps(value, sort_keys=True), file=stdout, flush=True)
        return
    print(
        "Meercata delivery: "
        f"pending={value.get('pending', 0)} "
        f"delivered={value.get('delivered', 0)} "
        f"dead_letters={value.get('dead_letters', value.get('dead_lettered', 0))}",
        file=stdout,
    )


def _list_transactions(
    store: StateStore,
    incomplete: bool,
    recovery_required: bool,
    as_json: bool,
    stdout: TextIO,
) -> int:
    if recovery_required:
        records = store.list_recovery_required()
    elif incomplete:
        records = store.list_incomplete()
    else:
        records = store.list_records()
    if as_json:
        print(json.dumps([record.to_dict() for record in records], sort_keys=True), file=stdout)
        return 0
    if not records:
        print("No transactions found.", file=stdout)
        return 0
    for record in records:
        print(
            f"{record.transaction_id} {record.state.value} {record.operation} {record.updated_utc}",
            file=stdout,
        )
    return 0


def _show_transaction(
    store: StateStore,
    transaction_id: str,
    as_json: bool,
    stdout: TextIO,
) -> int:
    record = store.load(transaction_id)
    if as_json:
        print(json.dumps(record.to_dict(), indent=2, sort_keys=True), file=stdout)
    else:
        print(f"transaction_id: {record.transaction_id}", file=stdout)
        print(f"operation: {record.operation}", file=stdout)
        print(f"state: {record.state.value}", file=stdout)
        print(f"actor: uid={record.actor.uid} gid={record.actor.gid}", file=stdout)
        print(f"created_utc: {record.created_utc}", file=stdout)
        print(f"updated_utc: {record.updated_utc}", file=stdout)
    return 0


def _print_rule_value(value: dict[str, object], as_json: bool, stdout: TextIO) -> int:
    if as_json:
        print(json.dumps(value, sort_keys=True), file=stdout)
        return 0
    if "candidate_id" in value:
        print(f"candidate_id: {value['candidate_id']}", file=stdout)
    if "status" in value:
        print(f"status: {value['status']}", file=stdout)
    if "source" in value:
        print(f"source: {value['source']}", file=stdout)
    active = value.get("active")
    if isinstance(active, dict):
        print(f"active_exists: {str(active.get('exists', False)).lower()}", file=stdout)
        if active.get("exists"):
            print(f"active_rules: {active.get('active_rules', 0)}", file=stdout)
            print(f"active_sha256: {active.get('sha256', '')}", file=stdout)
    if "candidate_count" in value:
        print(f"candidate_count: {value['candidate_count']}", file=stdout)
    for key in (
        "baseline_count",
        "candidate_count",
        "added_total",
        "removed_total",
        "changed_total",
        "reduction_percent",
        "policy_allowed",
    ):
        if key in value and not (key == "candidate_count" and "active" in value):
            print(f"{key}: {value[key]}", file=stdout)
    for key in ("added", "removed", "changed", "policy_reasons"):
        values = value.get(key)
        if isinstance(values, list):
            print(f"{key}: {', '.join(str(item) for item in values) or '-'}", file=stdout)
    return 0
