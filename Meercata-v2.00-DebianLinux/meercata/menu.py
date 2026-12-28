"""Interactive terminal presentation of the existing, gated v2 CLI.

Opening or navigating the menu does not collect health, start services, or
create state. The live alert viewer reads the configured EVE log.
"""

from __future__ import annotations

import io
import json
import os
from typing import Callable, Sequence, TextIO
from uuid import UUID

from meercata import __version__, update_sessions
from meercata.errors import MeercataError
from meercata.eve_viewer import follow_eve, format_event
from meercata.health_config import load_health_config
from meercata.paths import MeercataPaths
from meercata.pcap_regression import IDENTIFIER

BANNER = r"""
  |  \/  |  ___   ___  _ __  ___  __ _ | |_  __ _
  | |\/| | / _ \ / _ \| '__|/ __|/ _` || __|/ _` |
  | |  | ||  __/|  __/| |  | (__| (_| || |_| (_| |
  |_|  |_| \___| \___||_|   \___|\__,_| \__|\__,_|
  developer: Kreczlyxt
"""
Invoke = Callable[[Sequence[str], TextIO, TextIO], int]
Action = Callable[[], None]


def _plain(value: object) -> str:
    """Prevent configuration, event, and error text from controlling the terminal."""
    return "".join(
        char if char in "\n\t" or (ord(char) >= 32 and not 127 <= ord(char) <= 159)
        else f"\\x{ord(char):02x}"
        for char in str(value)
    )


class _Output:
    """Stream CLI output without accumulating a continuous health watch."""

    def __init__(self, stream: TextIO) -> None:
        self.stream = stream

    def write(self, value: str) -> int:
        self.stream.write(_plain(value))
        return len(value)

    def isatty(self) -> bool:
        return self.stream.isatty()

    def flush(self) -> None:
        self.stream.flush()


class TerminalMenu:
    def __init__(
        self, paths: MeercataPaths, invoke: Invoke,
        stdin: TextIO, stdout: TextIO, stderr: TextIO,
    ) -> None:
        self.paths = paths
        self.invoke = invoke
        self.stdin = stdin
        self.stdout = stdout
        self.stderr = stderr
        self.last_health = "NOT CHECKED (select Check requirements / health)"
        self.last_service = "NOT CHECKED"
        self.updated = False
        self.terminal = stdout.isatty() and os.environ.get("TERM", "dumb") != "dumb"
        self.color = self.terminal and "NO_COLOR" not in os.environ

    def run(self) -> int:
        try:
            self._menu("Main menu", (
                ("Suricata control", self._suricata),
                ("Threat Monitoring / health events", self._monitoring),
                ("Rules / YAML", self._rules),
                ("Hooks / firewall", self._firewall),
                ("Systemd / supervision", self._systemd),
                ("Configuration / paths (read-only)", lambda: self._perform(self._configuration)),
                ("Check requirements / health", self._health),
                ("Transactions / recovery", self._transactions),
                ("Update Meercata (signed repository)", self._command("--update")),
            ), root=True)
        except EOFError:
            self._print("\nInput closed. Bye.")
            return 0
        except KeyboardInterrupt:
            self._print("\nBye.")
            return 130
        if self.updated:
            from meercata.signed_update import reopen_menu

            try:
                reopen_menu()
            except OSError:
                self._print("[ERR] Cannot reopen the updated menu. Run /usr/bin/meercata menu.")
                return 3
            return 0
        self._print("Bye.")
        return 0

    def update_installed(self) -> None:
        """End the old Python session once the installed files have changed."""
        self.updated = True
        self._print("Update complete. Opening the new Meercata menu...")

    def _print(self, value: object = "") -> None:
        print(_plain(value), file=self.stdout, flush=True)

    def _read(self, prompt: str) -> str:
        print(prompt, end="", file=self.stdout, flush=True)
        update_sessions.wait_for_input(self.stdin)
        value = self.stdin.readline()
        if value == "":
            raise EOFError
        return value.strip()

    def _header(self, title: str) -> None:
        if self.terminal:
            print("\033[2J\033[H", end="", file=self.stdout)
        if self.color:
            print(f"\033[38;5;208m{BANNER}\033[0m", file=self.stdout)
        else:
            self._print(BANNER)
        self._print(f"  MEERCATA v2.00 | {__version__} | interactive")
        self._print(f"  Configuration : {self.paths.controller_config_file}")
        try:
            config = load_health_config(self.paths)
            self._print(f"  Profile       : {config.mode.upper()} | interface={config.interface} "
                        f"| queue={config.queue} | backend=nftables")
        except (MeercataError, OSError):
            self._print("  Profile       : UNCONFIGURED / UNREADABLE (menu remains available)")
        self._print(f"  Last health   : {self.last_health}")
        self._print(f"  Last service  : {self.last_service}")
        self._print("  Development build: managed IDS controls available; IPS and live rule promotion gated.")
        self._print(f"\n-- {title} --\n")

    def _menu(self, title: str, items: Sequence[tuple[str, Action]], *, root: bool = False,
              summary: Callable[[], str] | None = None) -> None:
        while not self.updated:
            self._header(title)
            if summary:
                self._print(summary() + "\n")
            for number, (label, _) in enumerate(items, 1):
                self._print(f"{number}) {label}")
            self._print("0) Quit" if root else "0) Back")
            try:
                choice = self._read("\nSelect option: ")
            except KeyboardInterrupt:
                if root:
                    raise
                return
            if choice in {"0", ""}:
                return
            actions = {str(number): action for number, (_, action) in enumerate(items, 1)}
            action = actions.get(choice)
            if action is None:
                self._perform(lambda: self._print("[ERR] Invalid selection."))
            else:
                action()

    def _perform(self, action: Action, confirmation: str | None = None) -> None:
        try:
            self._print()
            if confirmation and self._read(f"{confirmation} [y/N]: ").lower() not in {"y", "yes"}:
                self._print("Cancelled.")
            else:
                action()
        except KeyboardInterrupt:
            self._print("\nInterrupted. Returning to the menu.")
        except PermissionError:
            self._print("[ERR] Access denied. This action needs the installed service/operator permissions.")
        except (MeercataError, OSError, ValueError) as exc:
            self._print(f"[ERR] {exc}")
        if self.updated:
            return
        try:
            self._read("\nPress Enter to continue...")
        except KeyboardInterrupt:
            self._print()

    def _execute(self, argv: Sequence[str], *, pretty: bool = False) -> None:
        self._print("$ meercata " + " ".join(argv))
        output = io.StringIO() if pretty else _Output(self.stdout)
        code = self.invoke(argv, output, _Output(self.stderr))
        if pretty:
            text = output.getvalue()
            if text.strip():
                try:
                    self._print(json.dumps(json.loads(text), indent=2, ensure_ascii=True))
                except ValueError:
                    self._print(text)
        self._print(f"\nCommand exit code: {code}")
        if code == 3:
            self._print("Check configuration, installed permissions, and the reported error.")
        elif code == 130:
            self._print("Update interrupted." if tuple(argv) == ("--update",) else "Watch stopped.")

    def _command(self, *argv: str, confirmation: str | None = None, pretty: bool = False) -> Action:
        return lambda: self._perform(lambda: self._execute(argv, pretty=pretty), confirmation)

    def _unavailable(self, reason: str) -> Action:
        return lambda: self._perform(lambda: self._print(f"[UNAVAILABLE] {reason}"))

    def _health(self) -> None:
        self._perform(self._refresh_health)

    def _refresh_health(self) -> None:
        self.last_health = "UNKNOWN (refresh did not complete)"
        self.last_service = "UNKNOWN"
        output = io.StringIO()
        code = self.invoke(("health", "--json"), output, _Output(self.stderr))
        if not output.getvalue().strip():
            self._print(f"Health collection returned no report (exit {code}).")
            return
        report = json.loads(output.getvalue())
        self.last_health = f"{report['status'].upper()} at {report['generated_local']}"
        self._print(f"Health: {report['status'].upper()} | mode={report['mode']} | exit={code}")
        for check in report["checks"]:
            self._print(f"  {check['status'].upper():8} {check['id']:22} {check['summary']}")
            if check.get("remediation"):
                self._print(f"           -> {check['remediation']}")
            if check["id"] == "service":
                self.last_service = str(check["summary"])
        self._print("\nThis is a point-in-time health check; use health watch for continuous sampling.")

    def _suricata(self) -> None:
        self._menu("Suricata control", (
            ("IDS (sniff-only)", self._ids),
            ("IPS (NFQUEUE inline) [gated]", self._unavailable(
                "Public IPS activation is release-gated. The private qualification target is not exposed here.")),
            ("Status / refresh health", self._health),
            ("Watch health (Ctrl+C to stop)", self._command("health", "--watch")),
            ("Monitoring", self._monitoring),
        ))

    def _ids(self) -> None:
        self._menu("Managed IDS", (
            ("Status", self._command("ids", "status", "--json", pretty=True)),
            ("Start IDS", self._command("ids", "start", "--json", pretty=True,
                confirmation="Start the configured passive IDS service and record a transaction?")),
            ("Stop IDS", self._command("ids", "stop", "--json", pretty=True,
                confirmation="Stop the managed IDS service and record a transaction?")),
            ("Recent IDS transactions", self._command("ids", "transactions", "--json", pretty=True)),
            ("Recover interrupted IDS transaction", lambda: self._perform(self._recover_ids)),
            ("Configure capture interface / detect OS connection", lambda: self._perform(self._configure_interface)),
            ("Watch OS connection changes (read-only, Ctrl+C to stop)", self._command("ids", "watch-interface")),
        ))

    def _json_command(self, argv: Sequence[str]) -> dict:
        output = io.StringIO()
        code = self.invoke(argv, output, _Output(self.stderr))
        if code:
            raise ValueError(f"Interface request failed (exit {code}); see the reported error.")
        value = json.loads(output.getvalue())
        if not isinstance(value, dict):
            raise ValueError("Interface request returned an invalid report.")
        return value

    def _configure_interface(self) -> None:
        inventory = self._json_command(("ids", "interfaces", "--json"))
        interfaces = inventory["interfaces"]
        self._print(f"Current capture interface: {inventory.get('configured_interface') or 'not configured'}")
        detection = inventory.get("detected_connection", {})
        detected = detection.get("status") == "detected"
        if detected:
            self._print(f"Detected OS connection: {detection['interface']} ({detection['target']['kind']})")
            self._print("A) Use the detected OS connection (recommended)")
        elif detection.get("reason"):
            self._print(detection["reason"])
        if not interfaces:
            self._print("No Ethernet-compatible capture interfaces found.")
            return
        for number, item in enumerate(interfaces, 1):
            self._print(f"{number}) {item['name']} | {item['kind']} | {item['state']}"
                        + (" | current" if item["current"] else ""))
        choice = self._read("Interface number, A or Enter for detected connection, 0 to cancel: "
                            if detected else "Select interface number (0 or Enter cancels): ")
        automatic = detected and choice.lower() in {"", "a", "auto"}
        if choice == "0" or (not detected and choice == ""):
            self._print("Cancelled.")
            return
        if not automatic and (not choice.isascii() or not choice.isdecimal() or not 1 <= int(choice) <= len(interfaces)):
            raise ValueError("Choose one of the listed interface numbers.")
        selection = ("--auto",) if automatic else (interfaces[int(choice) - 1]["name"],)
        plan = self._json_command(("ids", "configure-interface", *selection, "--json"))
        interface = plan["interface"]
        self._print(f"Capture interface: {plan['previous_interface']} -> {plan['interface']}")
        if plan["previous_suricata_interface"] != plan["previous_interface"]:
            self._print(f"Sensor capture configuration: {plan['previous_suricata_interface']} -> {plan['interface']}")
        self._print("Capture and health monitoring will use the same interface after validation.")
        for warning in plan.get("warnings", []):
            self._print(warning)
        if not plan.get("changed", True):
            description = "OS connection" if automatic else "selected interface"
            self._print(f"Capture and health interface settings already match the {description}. No changes are needed.")
            return
        if plan["restart_required"]:
            self._print(f"The running {plan['unit']} will stop briefly and restart on the selected interface.")
        else:
            self._print("A stopped sensor stays stopped. An unchanged configuration needs no restart.")
        if self._read("Apply this interface configuration? [y/N]: ").lower() not in {"y", "yes"}:
            self._print("Cancelled.")
            return
        self.last_health, self.last_service = "NOT CHECKED (interface configuration requested)", "NOT CHECKED"
        result = self._json_command(("ids", "configure-interface", *selection, "--apply", "--plan",
                                     plan["plan_sha256"], "--json"))
        self._print(f"Interface configuration: {result.get('state', 'unknown')}")
        if result.get("state") == "COMMITTED":
            self._print(f"Capture interface: {interface}. Select health refresh to check the sensor.")
        if result.get("transaction_id"):
            self._print(f"Transaction: {result['transaction_id']}")

    def _recover_ids(self) -> None:
        transaction_id = self._uuid("IDS transaction ID")
        if transaction_id and self._read("Restore the transaction's prior IDS service state? [y/N]: ").lower() in {"y", "yes"}:
            self._execute(("ids", "recover", transaction_id, "--json"), pretty=True)
        else:
            self._print("Cancelled.")

    def _monitoring(self) -> None:
        self._menu("Threat Monitoring / health events", (
            ("Watch live IDS alerts (Ctrl+C to return)", self._watch_alerts),
            ("Last monitoring state", self._command("monitor", "status", "--json", pretty=True)),
            ("Recent health transitions", self._command("monitor", "events", "--json", "--limit", "20", pretty=True)),
            ("Collect and record health now", self._command("monitor", "run", "--json", pretty=True,
                confirmation="Record a health observation and enqueue any new transition?")),
            ("Check monitoring freshness", self._command("monitor", "freshness", "--json", pretty=True)),
            ("Watch health (Ctrl+C to stop)", self._command("health", "--watch")),
            ("HTTPS delivery", self._delivery),
            ("Recent IDS alerts (last 20)", self._command("alerts", "--limit", "20")),
            ("IDS alert delivery", self._alert_delivery),
        ))

    def _watch_alerts(self) -> None:
        try:
            config = load_health_config(self.paths)
            self._print(f"\nLive IDS alerts on {config.interface} | {config.eve_path}")
            self._print("Waiting for new alerts and capture statistics. Ctrl+C returns to the menu.\n")
            for event in follow_eve(config.eve_path):
                line = format_event(event, config.interface, color=self.color)
                if line is not None:
                    print(line, file=self.stdout, flush=True)
        except KeyboardInterrupt:
            return
        except (MeercataError, OSError, ValueError) as exc:
            self._print(f"[ERR] Cannot watch EVE alerts: {exc}")
            try:
                self._read("\nPress Enter to continue...")
            except KeyboardInterrupt:
                return

    def _delivery(self) -> None:
        self._menu("HTTPS delivery", (
            ("Queue status", self._command("monitor", "delivery-status", "--json", pretty=True)),
            ("Delivery health", self._command("monitor", "delivery-health", "--json", pretty=True)),
            ("Undeliverable events", self._command("monitor", "dead-letters", "--json", "--limit", "20", pretty=True)),
            ("Deliver due events now", self._command("monitor", "deliver", "--json", pretty=True,
                confirmation="Send due health events to the root-configured HTTPS collector?")),
        ))

    def _alert_delivery(self) -> None:
        from meercata.forwarding import menu_summary

        self._menu("IDS alert delivery", (
            ("Checkpoint / queue status", self._command("alert-delivery", "status", "--json", pretty=True)),
            ("Delivery health", self._command("alert-delivery", "health", "--json", pretty=True)),
            ("Undeliverable alerts", self._command("alert-delivery", "dead-letters", "--json", pretty=True)),
            ("Collect and deliver alerts now", self._command("alert-delivery", "run", "--json", pretty=True,
                confirmation="Send due IDS alerts now, even if automatic forwarding is paused?")),
            ("API connection / endpoint hostname / pair sensor", self._api_connection),
            ("Pause automatic forwarding (root)", self._command("alert-delivery", "pause")),
            ("Resume automatic forwarding (root)", self._command("alert-delivery", "resume")),
            ("Forwarding status / last worker result", self._command("alert-delivery", "forwarding-status")),
        ), summary=lambda: menu_summary(self.paths))

    def _api_connection(self) -> None:
        def manage():
            if os.geteuid() != 0:
                self._print("Use a root terminal to pair, test or reveal an API key.")
                self._execute(("alert-delivery", "connection"))
                return
            self._print("SEC//OPS API management")
            self._print("To pause or resume alert forwarding, go back and choose 6 or 7.")
            self._print("1) View connection and endpoint (default)")
            self._print("2) Generate a key and pair with SEC//OPS")
            self._print("3) Show the active API key")
            self._print("4) Configure a new HTTPS endpoint and pair")
            self._print("5) Test the active connection without sending an alert")
            self._print("6) Resume pairing with the pending key")
            self._print("0) Back")
            choice = self._read("Show the API key alongside endpoint details? Type y or choose 0–6 [1]  ").lower()
            actions = {"2": "generate", "4": "configure", "5": "test", "6": "resume"}
            if choice in actions:
                self._execute(("alert-delivery", "pair", actions[choice]))
            elif choice in {"", "1", "n", "no"}:
                self._execute(("alert-delivery", "connection"))
            elif choice in {"y", "yes"} or (choice == "3" and self._read(
                    "Reveal the current API key on this terminal? [y/N] ").lower() in {"y", "yes"}):
                self._execute(("alert-delivery", "connection", "--show-token"))
            elif choice not in {"0", "3"}:
                self._print("Invalid selection.")
        self._perform(manage)

    def _rules(self) -> None:
        self._menu("Rules / YAML", (
            ("Active rules / latest candidate", self._command("rules", "status", "--json", pretty=True)),
            ("Stage an ET/Open candidate", self._command("rules", "stage", "--json", pretty=True,
                confirmation="Download and stage ET/Open rules, writing candidate state and audit records?")),
            ("Compare candidate with active rules", lambda: self._perform(lambda: self._candidate("diff"))),
            ("Validate candidate", lambda: self._perform(lambda: self._candidate("validate"))),
            ("Test candidate against a PCAP pack", lambda: self._perform(lambda: self._candidate("regress"))),
            ("Promote candidate [gated]", self._unavailable("Live rule promotion remains release-gated.")),
            ("Edit rules / YAML [not migrated]", self._unavailable(
                "Direct YAML editing and rule toggles have not been migrated to the v2 transaction workflow.")),
        ))

    def _uuid(self, prompt: str) -> str | None:
        value = self._read(prompt + " (blank cancels): ")
        if not value:
            self._print("Cancelled.")
            return None
        try:
            if str(UUID(value)) != value:
                raise ValueError
        except ValueError:
            raise ValueError("Enter a canonical lowercase UUID from the status/list output.") from None
        return value

    def _candidate(self, operation: str) -> None:
        candidate = self._uuid("Candidate ID")
        if candidate is None:
            return
        argv = ["rules", operation, candidate]
        if operation == "regress":
            pack = self._read("PCAP pack ID (for example production-baseline-v1; blank cancels): ")
            if not pack:
                self._print("Cancelled.")
                return
            if IDENTIFIER.fullmatch(pack) is None:
                raise ValueError("Pack ID must start with a lowercase letter or digit and contain "
                                 "1-64 lowercase letters, digits, dots, hyphens or underscores.")
            argv.append(pack)
        if operation != "diff" and self._read(
            "Run candidate testing and write its result/audit records? [y/N]: "
        ).lower() not in {"y", "yes"}:
            self._print("Cancelled.")
            return
        self._execute((*argv, "--json"), pretty=True)

    def _firewall(self) -> None:
        self._menu("Hooks / firewall", (
            ("Inspect configured capture health (includes hooks in IPS mode)", self._health),
            ("Activation / cleanup / bypass [gated]", self._unavailable(
                "The menu exposes no firewall mutations. v2 owns only its nftables table; "
                "the transaction-bound activation and bypass helpers remain private.")),
        ))

    def _systemd(self) -> None:
        self._menu("Systemd / supervision", (
            ("Suricata readiness / health", self._health),
            ("Monitor freshness", self._command("monitor", "freshness", "--json", pretty=True)),
            ("Delivery health", self._command("monitor", "delivery-health", "--json", pretty=True)),
            ("Enable / start / stop services [unavailable]", self._unavailable(
                "Service lifecycle changes are not exposed in the v2 menu. "
                "Package installation enables no services or timers.")),
        ))

    def _configuration(self) -> None:
        self._print("Configuration is read-only here; no v1 home-directory defaults are imported.")
        self._print(f"Controller configuration: {self.paths.controller_config_file}")
        self._print(f"Suricata configuration: {self.paths.suricata_config_file}")
        self._execute(("paths",))
        config = load_health_config(self.paths)
        self._print(f"Mode: {config.mode} | interface: {config.interface} | queue: {config.queue}")
        self._print(f"EVE: {config.eve_path}\nSocket: {config.socket_path}")
        self._print("Configuration editing is not migrated. Credentials are never displayed.")

    def _transactions(self) -> None:
        self._menu("Transactions / recovery", (
            ("List transactions", self._command("transactions", "list")),
            ("Incomplete transactions", self._command("transactions", "list", "--incomplete")),
            ("Recovery-required transactions", self._command("transactions", "list", "--recovery-required")),
            ("Inspect a transaction", lambda: self._perform(self._transaction)),
        ))

    def _transaction(self) -> None:
        transaction = self._uuid("Transaction ID")
        if transaction is not None:
            self._execute(("transactions", "show", transaction, "--json"), pretty=True)
