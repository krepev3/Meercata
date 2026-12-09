import io
import json
from pathlib import Path

import pytest

from meercata.cli import main
from meercata.paths import MeercataPaths


def event(priority=2):
    return {"event_type": "alert", "in_iface": "eth1", "timestamp": "08:22",
            "alert": {"severity": priority, "action": "allowed", "signature": "Test rule"}}


@pytest.fixture
def sensor(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    paths.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="eth1"\n')
    paths.suricata_log_dir.mkdir(parents=True)
    eve = paths.suricata_log_dir / "eve.json"
    eve.write_text("".join(json.dumps(event(p)) + "\n" for p in (3, 1, 2, 4)))
    return paths, eve


def test_recent_cli_json_filters_before_applying_limit_and_remains_read_only(sensor):
    paths, eve = sensor
    before = {path: path.read_bytes() for path in (eve, paths.controller_config_file)}
    output, errors = io.StringIO(), io.StringIO()
    code = main(["alerts", "--limit", "1", "--max-priority", "2", "--json"],
                paths=paths, stdout=output, stderr=errors)
    value = json.loads(output.getvalue())
    assert code == 0 and errors.getvalue() == ""
    assert value["events"] == [event(2)]
    assert value["schema_version"] == 1
    assert value["count"] == value["limit"] == 1
    assert value["max_priority"] == 2
    assert value["scan_limited"] is False
    assert {path: path.read_bytes() for path in before} == before
    assert not paths.state_dir.exists() and not paths.run_dir.exists()


def test_alert_history_json_conforms_to_installed_contract(sensor):
    jsonschema = pytest.importorskip("jsonschema")
    paths, _ = sensor
    output = io.StringIO()
    assert main(["alerts", "--json"], paths=paths, stdout=output) == 0
    schema = json.loads((Path(__file__).parents[1] / "schemas/alerts-v1.schema.json").read_text())
    jsonschema.validate(json.loads(output.getvalue()), schema)


def test_recent_cli_plain_output_is_safe_for_terminals(sensor):
    paths, eve = sensor
    alert = event(1)
    alert["alert"]["signature"] = "bad\x1b[2J\n\u202evalue"
    eve.write_text(json.dumps(alert) + "\n")
    output = io.StringIO()
    assert main(["alerts"], paths=paths, stdout=output) == 0
    text = output.getvalue()
    assert "P1 HIGH" in text and "bad?[2J??value" in text
    assert "\x1b" not in text and "\u202e" not in text
    assert len(text.splitlines()) == 2


def test_recent_cli_empty_log_is_success_and_json_is_not_mixed_with_prose(sensor):
    paths, eve = sensor
    eve.write_bytes(b"")
    output = io.StringIO()
    assert main(["alerts", "--json"], paths=paths, stdout=output) == 0
    assert json.loads(output.getvalue())["events"] == []
    output = io.StringIO()
    assert main(["alerts"], paths=paths, stdout=output) == 0
    assert "No matching alerts" in output.getvalue()


def test_recent_cli_reports_scan_limit_without_contaminating_json(sensor, monkeypatch):
    paths, eve = sensor
    monkeypatch.setattr("meercata.eve_viewer.MAX_RECENT_SCAN_BYTES", len(eve.read_bytes()) - 1)
    output, errors = io.StringIO(), io.StringIO()
    assert main(["alerts"], paths=paths, stdout=output, stderr=errors) == 0
    assert "Search limited" in errors.getvalue()
    output, errors = io.StringIO(), io.StringIO()
    assert main(["alerts", "--json"], paths=paths, stdout=output, stderr=errors) == 0
    assert json.loads(output.getvalue())["scan_limited"] is True
    assert errors.getvalue() == ""


@pytest.mark.parametrize("problem,message", [("missing", "missing"), ("symlink", "safely"),
                                            ("unreadable", "permission")])
def test_recent_cli_returns_actionable_read_errors(sensor, monkeypatch, problem, message):
    paths, eve = sensor
    if problem == "missing":
        eve.unlink()
    elif problem == "symlink":
        saved = eve.with_suffix(".saved")
        eve.rename(saved)
        eve.symlink_to(saved)
    else:
        def denied(_path):
            raise PermissionError("untrusted details\x1b[2J")
        monkeypatch.setattr("meercata.eve_viewer._open_eve", denied)
    output, errors = io.StringIO(), io.StringIO()
    assert main(["alerts", "--json"], paths=paths, stdout=output, stderr=errors) == 3
    assert message in errors.getvalue()
    assert output.getvalue() == ""
    assert "\x1b" not in errors.getvalue()


def test_recent_cli_missing_config_does_not_create_state(tmp_path):
    output, errors = io.StringIO(), io.StringIO()
    assert main(["alerts"], paths=MeercataPaths.isolated(tmp_path),
                stdout=output, stderr=errors) == 3
    assert "configuration" in errors.getvalue()
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("arguments", [["--limit", "0"], ["--limit", "101"],
                                        ["--limit", "n"], ["--max-priority", "0"],
                                        ["--max-priority", "5"], ["--watch", "--limit", "2"]])
def test_alert_cli_rejects_invalid_or_conflicting_options(arguments):
    with pytest.raises(SystemExit) as exc:
        main(["alerts", *arguments])
    assert exc.value.code == 2


@pytest.mark.parametrize("as_json", [True, False])
def test_alert_watch_filters_alerts_retains_stats_and_exits_cleanly(sensor, monkeypatch, as_json):
    paths, eve = sensor
    stats = {"event_type": "stats", "stats": {"capture": {"kernel_packets": 42, "kernel_drops": 0}}}

    def follow(path):
        assert path == eve
        for value in [event(3), event(1), stats, {**event(1), "in_iface": "other0"},
                      {"event_type": "dns"}]:
            yield value
        raise KeyboardInterrupt

    monkeypatch.setattr("meercata.cli.follow_eve", follow)
    output, errors = io.StringIO(), io.StringIO()
    args = ["alerts", "--watch", "--max-priority", "1"] + (["--json"] if as_json else [])
    assert main(args, paths=paths, stdout=output, stderr=errors) == 130
    if as_json:
        assert [json.loads(line) for line in output.getvalue().splitlines()] == [event(1), stats]
        assert errors.getvalue() == ""
    else:
        assert "P1 HIGH" in output.getvalue() and "P3" not in output.getvalue()
        assert "STATS  packets=42  drops=0" in output.getvalue()
        assert "Ctrl+C" in errors.getvalue()


@pytest.mark.parametrize("no_color,term,colored", [(False, "xterm", True),
                                                  (True, "xterm", False), (False, "dumb", False)])
def test_alert_cli_respects_terminal_color_preferences(sensor, monkeypatch, no_color, term, colored):
    class Terminal(io.StringIO):
        def isatty(self):
            return True

    paths, _ = sensor
    monkeypatch.setenv("TERM", term)
    monkeypatch.delenv("NO_COLOR", raising=False)
    if no_color:
        monkeypatch.setenv("NO_COLOR", "")
    output = Terminal()
    assert main(["alerts"], paths=paths, stdout=output) == 0
    assert ("\033[1;31m" in output.getvalue()) == colored
    output = Terminal()
    assert main(["alerts", "--json"], paths=paths, stdout=output) == 0
    assert "\x1b" not in output.getvalue()


def test_alert_watch_opens_at_eof_with_real_reader(sensor, monkeypatch):
    paths, eve = sensor
    ticks = []

    def advance(_seconds):
        if ticks:
            raise KeyboardInterrupt
        ticks.append(True)
        with eve.open("a") as out:
            out.write(json.dumps(event(1)) + "\n")

    monkeypatch.setattr("meercata.eve_viewer.time.sleep", advance)
    output = io.StringIO()
    assert main(["alerts", "--watch", "--json"], paths=paths, stdout=output) == 130
    assert json.loads(output.getvalue()) == event(1)
