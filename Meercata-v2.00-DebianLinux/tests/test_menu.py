from __future__ import annotations

import io
import json
from pathlib import Path

import pytest

from meercata.cli import main
from meercata.errors import RuleOperationError
from meercata.health_models import HealthCheck, HealthReport, HealthStatus
from meercata.menu import TerminalMenu
from meercata.paths import MeercataPaths

ID = "11111111-2222-4333-8444-555555555555"


class Terminal(io.StringIO):
    def isatty(self) -> bool:
        return True


@pytest.fixture(autouse=True)
def plain_terminal(monkeypatch):
    monkeypatch.setenv("TERM", "dumb")


def exercise(tmp_path, script, *, invoke=None):
    calls = []
    output, errors = Terminal(), Terminal()

    def record(argv, stdout, stderr):
        calls.append(tuple(argv))
        if invoke:
            return invoke(argv, stdout, stderr)
        print(json.dumps({"status": "test-result"}), file=stdout)
        return 0

    menu = TerminalMenu(MeercataPaths.isolated(tmp_path), record, Terminal(script), output, errors)
    code = menu.run()
    return code, output.getvalue(), errors.getvalue(), calls


def test_interface_watch_menu_is_read_only_and_preserves_existing_numbers(tmp_path):
    def stop(argv, stdout, stderr):
        return 130

    code, output, errors, calls = exercise(tmp_path, "1\n1\n7\n\n0\n0\n0\n", invoke=stop)
    assert code == 0 and not errors
    assert calls == [("ids", "watch-interface")]
    assert "Watch OS connection changes" in output and "Watch stopped." in output
    assert "Apply this interface" not in output


def test_ids_delivery_menu_exposes_read_only_api_connection(tmp_path, monkeypatch):
    monkeypatch.setattr('meercata.menu.os.geteuid', lambda: 1000)
    code, output, errors, calls = exercise(tmp_path, '2\n9\n5\n\n0\n0\n0\n')
    assert code == 0 and not errors
    assert calls == [('alert-delivery', 'connection')]
    assert 'API connection / endpoint hostname' in output


@pytest.mark.parametrize('uid,answer,reveal', [(1000,'',False),(0,'',False),(0,'n',False),(0,'y',True)])
def test_api_connection_menu_key_reveal_is_explicit_and_root_only(tmp_path, monkeypatch, uid, answer, reveal):
    monkeypatch.setattr('meercata.menu.os.geteuid', lambda: uid)
    choice = answer+'\n' if uid == 0 else ''
    code, output, errors, calls = exercise(tmp_path, '2\n9\n5\n'+choice+'\n0\n0\n0\n')
    assert code == 0 and not errors
    assert calls == [('alert-delivery','connection') + (('--show-token',) if reveal else ())]
    assert ('Show the API key alongside' in output) == (uid == 0)


@pytest.mark.parametrize("answer,applies", [("", False), ("n", False), ("y", True)])
def test_interface_selector_previews_and_requires_default_no_confirmation(tmp_path, answer, applies):
    def invoke(argv, stdout, stderr):
        if argv[1] == "interfaces":
            result = {"configured_interface": "eth0", "interfaces": [
                {"name": "eth0", "kind": "ethernet", "state": "down", "current": True},
                {"name": "wlan0", "kind": "wifi", "state": "up", "current": False}]}
        elif "--apply" not in argv:
            result = {"previous_interface": "eth0", "previous_suricata_interface": "eth0",
                      "interface": "wlan0", "restart_required": True,
                      "unit": "suricata.service", "plan_sha256": "a" * 64}
        else:
            result = {"state": "COMMITTED"}
        print(json.dumps(result), file=stdout)
        return 0

    code, output, _, calls = exercise(tmp_path,
        f"1\n1\n6\n2\n{answer}\n\n0\n0\n0\n", invoke=invoke)
    assert code == 0
    assert calls[:2] == [("ids", "interfaces", "--json"),
                         ("ids", "configure-interface", "wlan0", "--json")]
    assert len(calls) == (3 if applies else 2)
    if applies:
        assert calls[2] == ("ids", "configure-interface", "wlan0", "--apply", "--plan", "a" * 64, "--json")
    else:
        assert "Cancelled." in output
    assert "stop briefly and restart" in output


@pytest.mark.parametrize("changed", [True, False])
@pytest.mark.parametrize("automatic", [True, False])
def test_selector_detects_connection_and_skips_matching_settings_for_both_choices(tmp_path, changed, automatic):
    def invoke(argv, stdout, stderr):
        if argv[1] == "interfaces":
            result = {"configured_interface": "eth1" if changed else "wlan0",
                      "detected_connection": {"status": "detected", "interface": "wlan0", "target": {"kind": "wifi"}},
                      "interfaces": [{"name": "wlan0", "kind": "wifi", "state": "up", "current": not changed}]}
        elif "--apply" not in argv:
            result = {"previous_interface": "eth1" if changed else "wlan0",
                      "previous_suricata_interface": "eth1" if changed else "wlan0",
                      "interface": "wlan0", "changed": changed, "restart_required": changed,
                      "unit": "suricata.service", "plan_sha256": "b" * 64}
        else:
            result = {"state": "COMMITTED", "transaction_id": ID}
        print(json.dumps(result), file=stdout)
        return 0

    script = "1\n1\n6\n" + ("\n" if automatic else "1\n") + ("y\n" if changed else "") + "\n0\n0\n0\n"
    code, output, _, calls = exercise(tmp_path, script, invoke=invoke)
    assert code == 0
    choice = "--auto" if automatic else "wlan0"
    assert calls[:2] == [("ids", "interfaces", "--json"), ("ids", "configure-interface", choice, "--json")]
    assert "Detected OS connection: wlan0" in output
    if changed:
        assert calls[2] == ("ids", "configure-interface", choice, "--apply", "--plan", "b" * 64, "--json")
        assert "COMMITTED" in output
    else:
        assert len(calls) == 2
        assert "No changes are needed" in output
        assert "Apply this interface" not in output


@pytest.mark.parametrize("argv", [[], ["menu"]])
def test_interactive_entry_opens_without_installation_or_state(tmp_path, argv):
    output = Terminal()

    def forbidden(_paths):
        pytest.fail("merely opening the menu must not initialize a backend")

    assert main(argv, paths=MeercataPaths.isolated(tmp_path), stdin=Terminal("0\n"),
                stdout=output, health_factory=forbidden, rules_factory=forbidden,
                monitor_factory=forbidden, delivery_factory=forbidden) == 0
    text = output.getvalue()
    assert "MEERCATA v2.00" in text
    assert "UNCONFIGURED / UNREADABLE" in text
    assert "1) Suricata control" in text
    assert "2) Threat Monitoring" in text
    assert "8) Transactions / recovery" in text
    assert "Bye." in text
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("input_tty,output_tty", [(False, False), (False, True), (True, False)])
def test_explicit_menu_refuses_noninteractive_streams(tmp_path, input_tty, output_tty):
    stdin = Terminal("0\n") if input_tty else io.StringIO("0\n")
    stdout = Terminal() if output_tty else io.StringIO()
    stderr = io.StringIO()
    assert main(["menu"], paths=MeercataPaths.isolated(tmp_path), stdin=stdin,
                stdout=stdout, stderr=stderr) == 2
    assert "requires an interactive" in stderr.getvalue()
    assert "Select option" not in stdout.getvalue()


def test_noninteractive_no_arguments_retains_help(tmp_path):
    stdout = io.StringIO()
    assert main([], paths=MeercataPaths.isolated(tmp_path), stdin=io.StringIO(), stdout=stdout) == 2
    assert "usage:" in stdout.getvalue()
    assert "Select option" not in stdout.getvalue()


def test_gate_entries_never_dispatch_a_command(tmp_path):
    script = "1\n2\n\n0\n3\n6\n\n7\n\n0\n4\n2\n\n0\n5\n4\n\n0\n0\n"
    code, output, _, calls = exercise(tmp_path, script)
    assert code == 0
    assert calls == []
    assert output.count("[UNAVAILABLE]") == 5
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("script,expected", [
    ("1\n1\n1\n\n0\n0\n0\n", ("ids", "status", "--json")),
    ("1\n1\n4\n\n0\n0\n0\n", ("ids", "transactions", "--json")),
    ("2\n2\n\n0\n0\n", ("monitor", "status", "--json")),
    ("2\n3\n\n0\n0\n", ("monitor", "events", "--json", "--limit", "20")),
    ("2\n5\n\n0\n0\n", ("monitor", "freshness", "--json")),
    ("2\n7\n1\n\n0\n0\n0\n", ("monitor", "delivery-status", "--json")),
    ("2\n7\n2\n\n0\n0\n0\n", ("monitor", "delivery-health", "--json")),
    ("2\n7\n3\n\n0\n0\n0\n", ("monitor", "dead-letters", "--json", "--limit", "20")),
    ("2\n8\n\n0\n0\n", ("alerts", "--limit", "20")),
    ("2\n9\n1\n\n0\n0\n0\n", ("alert-delivery", "status", "--json")),
    ("2\n9\n2\n\n0\n0\n0\n", ("alert-delivery", "health", "--json")),
    ("2\n9\n3\n\n0\n0\n0\n", ("alert-delivery", "dead-letters", "--json")),
    ("3\n1\n\n0\n0\n", ("rules", "status", "--json")),
    (f"3\n3\n{ID}\n\n0\n0\n", ("rules", "diff", ID, "--json")),
    ("8\n1\n\n0\n0\n", ("transactions", "list")),
    ("8\n2\n\n0\n0\n", ("transactions", "list", "--incomplete")),
    ("8\n3\n\n0\n0\n", ("transactions", "list", "--recovery-required")),
    (f"8\n4\n{ID}\n\n0\n0\n", ("transactions", "show", ID, "--json")),
])
def test_menu_routes_existing_read_commands(tmp_path, script, expected):
    code, output, _, calls = exercise(tmp_path, script)
    assert code == 0
    assert calls == [expected]
    assert "Command exit code: 0" in output


@pytest.mark.parametrize("prefix,suffix,expected", [
    ("1\n1\n2\n", "\n0\n0\n0\n", ("ids", "start", "--json")),
    ("1\n1\n3\n", "\n0\n0\n0\n", ("ids", "stop", "--json")),
    ("2\n4\n", "\n0\n0\n", ("monitor", "run", "--json")),
    ("2\n7\n4\n", "\n0\n0\n0\n", ("monitor", "deliver", "--json")),
    ("2\n9\n4\n", "\n0\n0\n0\n", ("alert-delivery", "run", "--json")),
    ("3\n2\n", "\n0\n0\n", ("rules", "stage", "--json")),
    (f"3\n4\n{ID}\n", "\n0\n0\n", ("rules", "validate", ID, "--json")),
    (f"3\n5\n{ID}\nproduction-baseline-v1\n", "\n0\n0\n",
     ("rules", "regress", ID, "production-baseline-v1", "--json")),
])
@pytest.mark.parametrize("answer,allowed", [("", False), ("n", False), ("maybe", False), ("yes", True)])
def test_mutating_actions_require_explicit_confirmation(tmp_path, prefix, suffix, expected, answer, allowed):
    code, output, _, calls = exercise(tmp_path, prefix + answer + "\n" + suffix)
    assert code == 0
    assert calls == ([expected] if allowed else [])
    if not allowed:
        assert "Cancelled." in output


@pytest.mark.parametrize("value", ["--help", "../../etc/passwd", "not-a-uuid", ID.replace("-", "")])
def test_bad_candidate_input_cannot_become_options_or_paths(tmp_path, value):
    code, output, _, calls = exercise(tmp_path, f"3\n3\n{value}\n\n0\n0\n")
    assert code == 0
    assert calls == []
    assert "canonical lowercase UUID" in output


@pytest.mark.parametrize("value", ["--help", "../pack", "pack;id", "a b"])
def test_bad_pack_input_cannot_reach_backend(tmp_path, value):
    _, output, _, calls = exercise(tmp_path, f"3\n5\n{ID}\n{value}\n\n0\n0\n")
    assert calls == []
    assert "Pack ID" in output


def test_blank_candidate_cancels_without_backend_call(tmp_path):
    _, output, _, calls = exercise(tmp_path, "3\n3\n\n\n0\n0\n")
    assert calls == []
    assert "Cancelled." in output


def test_pack_identifier_matches_existing_regression_contract(tmp_path):
    _, _, _, calls = exercise(tmp_path, f"3\n5\n{ID}\nsite.v1\nyes\n\n0\n0\n")
    assert calls == [("rules", "regress", ID, "site.v1", "--json")]


def test_health_snapshot_uses_existing_provider_and_updates_dashboard(tmp_path):
    report = HealthReport("ids", (HealthCheck("service", HealthStatus.DEGRADED, "service is starting"),))

    class Health:
        def collect(self):
            return report

    output = Terminal()
    assert main(["menu"], paths=MeercataPaths.isolated(tmp_path), stdin=Terminal("7\n\n0\n"),
                stdout=output, health_factory=lambda _paths: Health()) == 0
    assert "Health: DEGRADED | mode=ids | exit=1" in output.getvalue()
    assert "Last health   : DEGRADED at" in output.getvalue()
    assert "Last service  : service is starting" in output.getvalue()


def test_missing_configuration_health_is_unknown_and_menu_survives(tmp_path):
    output = Terminal()
    assert main(["menu"], paths=MeercataPaths.isolated(tmp_path), stdin=Terminal("7\n\n0\n"), stdout=output) == 0
    assert "Health: UNKNOWN" in output.getvalue()
    assert "Last health   : UNKNOWN at" in output.getvalue()
    assert list(tmp_path.iterdir()) == []


def test_watch_interrupt_returns_to_menu_and_preserves_provider(tmp_path):
    calls = []

    class Health:
        def collect(self):
            calls.append("collect")
            return HealthReport("ids", (HealthCheck("service", HealthStatus.HEALTHY, "running"),))

    def interrupt(_seconds):
        raise KeyboardInterrupt

    output = Terminal()
    assert main(["menu"], paths=MeercataPaths.isolated(tmp_path), stdin=Terminal("1\n4\n\n0\n0\n"),
                stdout=output, health_factory=lambda _paths: Health(), sleeper=interrupt) == 0
    assert calls == ["collect"]
    assert "Watch stopped." in output.getvalue()
    assert "Bye." in output.getvalue()


def test_cli_error_is_visible_sanitized_and_does_not_exit_menu(tmp_path):
    class Rules:
        def status(self):
            raise RuleOperationError("unsafe display \x1b[2J")

    output, errors = Terminal(), Terminal()
    assert main(["menu"], paths=MeercataPaths.isolated(tmp_path), stdin=Terminal("3\n1\n\n0\n0\n"),
                stdout=output, stderr=errors, rules_factory=lambda _paths: Rules()) == 0
    assert "unsafe display \\x1b[2J" in errors.getvalue()
    assert "\x1b" not in errors.getvalue()
    assert "Command exit code: 3" in output.getvalue()


def test_permission_failure_preserves_menu(tmp_path):
    def fail(*args):
        raise PermissionError("protected state")

    code, output, _, _ = exercise(tmp_path, "8\n1\n\n0\n0\n", invoke=fail)
    assert code == 0
    assert "Access denied" in output
    assert "Bye." in output


def test_eof_during_confirmation_cancels_without_dispatch(tmp_path):
    code, output, _, calls = exercise(tmp_path, "3\n2\n")
    assert code == 0
    assert calls == []
    assert "Input closed" in output


def test_ctrl_c_at_main_prompt_exits_cleanly(tmp_path):
    class Interrupted(Terminal):
        def readline(self, *args):
            raise KeyboardInterrupt

    output = Terminal()
    assert main(["menu"], paths=MeercataPaths.isolated(tmp_path), stdin=Interrupted(), stdout=output) == 130
    assert "Bye." in output.getvalue()


def test_invalid_selection_can_be_retried(tmp_path):
    code, output, _, calls = exercise(tmp_path, "wrong\n\n0\n")
    assert code == 0
    assert calls == []
    assert "Invalid selection" in output


def test_configuration_view_does_not_print_delivery_credentials(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    paths.controller_config_file.write_text(
        'schema_version=1\n[health]\nmode="ids"\ninterface="eth0"\n'
        '[monitor_delivery]\nendpoint="https://private-collector.example/secret-path"\n'
        'token_file="/etc/meercata/credentials/private-token"\n'
    )
    before = paths.controller_config_file.read_bytes()
    code, output, _, calls = exercise(tmp_path, "6\n\n0\n")
    assert code == 0
    assert calls == [("paths",)]
    assert "interface: eth0" in output
    assert "secret-path" not in output
    assert "private-token" not in output
    assert paths.controller_config_file.read_bytes() == before


def test_no_color_environment_disables_banner_color(tmp_path, monkeypatch):
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.setenv("NO_COLOR", "")
    _, output, _, _ = exercise(tmp_path, "0\n")
    assert "\x1b[38;5;208m" not in output


@pytest.mark.parametrize("color", [True, False])
def test_live_alert_menu_returns_directly_on_interrupt(tmp_path, monkeypatch, color):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    paths.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="eth1"\n')
    def live(path):
        assert path == paths.suricata_log_dir / "eve.json"
        yield {"event_type": "alert", "in_iface": "eth1",
               "alert": {"severity": 1, "action": "allowed", "signature": "Test rule"}}
        raise KeyboardInterrupt
    monkeypatch.setattr("meercata.menu.follow_eve", live)
    monkeypatch.setenv("TERM", "xterm")
    monkeypatch.delenv("NO_COLOR", raising=False)
    if not color:
        monkeypatch.setenv("NO_COLOR", "1")
    code, output, _, calls = exercise(tmp_path, "2\n1\n0\n0\n")
    assert code == 0 and not calls
    assert "ALERT [P1 HIGH]  allowed  Test rule" in output
    assert ("\033[1;31m" in output) == color
    assert output.count("-- Threat Monitoring / health events --") == 2
    assert "Press Enter to continue" not in output
    assert "Bye." in output


@pytest.mark.parametrize('number,action',[('2','generate'),('4','configure'),('5','test'),('6','resume')])
def test_pairing_menu_uses_only_fixed_operations(tmp_path,monkeypatch,number,action):
    monkeypatch.setattr('meercata.menu.os.geteuid',lambda:0)
    code,output,errors,calls=exercise(tmp_path,'2\n9\n5\n'+number+'\n\n0\n0\n0\n')
    assert not errors and code==0
    assert calls==[('alert-delivery','pair',action)]
    assert 'SEC//OPS API management' in output
