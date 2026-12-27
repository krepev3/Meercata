import argparse
from types import SimpleNamespace
import json

import pytest

from tools import observe_ids_soak as soak


def health(packets, drops=0, cpu=2.0, rss=3.0, status="healthy", source="iface-stat"):
    return {"status": status, "exit_code": 0 if status == "healthy" else 2,
            "checks": [
                {"id": "packet_loss", "required": True, "status": status, "summary": "capture",
                 "observed": {"packets": packets, "drops": drops, "source": source}},
                {"id": "process_resources", "required": True, "status": "healthy",
                 "summary": "resources", "observed": {"cpu_percent": cpu, "rss_percent": rss}},
            ]}


def test_full_duration_and_progress_are_required():
    stats = soak.Statistics(135)
    stats.add(health(100, cpu=None), 0)
    stats.add(health(200, cpu=4.0, rss=3.1), 60)
    with pytest.raises(soak.Incomplete, match="duration"):
        stats.finish(86399, 86400)
    with pytest.raises(soak.Incomplete, match="duration"):
        stats.finish(86400, 86400)
    summary = stats.finish(60, 60)
    assert summary["health_reports"] == 2
    assert summary["capture_packet_delta"] == 100
    assert summary["capture_drop_delta"] == 0
    assert summary["sampled_cpu_peak_percent_one_core"] == 4.0
    assert summary["sampled_rss_peak_percent_host_ram"] == 3.1


def test_full_day_requires_samples_through_the_actual_deadline():
    stats = soak.Statistics(135, window_start=100)
    for elapsed in range(0, 86401, 60):
        stats.add(health(100 + elapsed, cpu=None if elapsed == 0 else 2.0), 100 + elapsed)
    summary = stats.finish(86400.5, 86400)
    assert summary["health_reports"] == 1441
    assert summary["observed_window_seconds"] == 86400
    assert summary["capture_drop_delta"] == 0


def test_missed_sampling_window_is_incomplete_even_with_healthy_reports():
    stats = soak.Statistics(135)
    stats.add(health(100), 0)
    with pytest.raises(soak.Incomplete, match="Sampling gap"):
        stats.add(health(200), 136)
    assert stats.summary()["maximum_sampling_gap_seconds"] == 136


@pytest.mark.parametrize("report", [
    health(200, status="critical"), health(200, rss=float("nan")),
    health(200, cpu=float("inf")), health(200, rss=True), health(200, drops=True),
    health(200, source=None),
])
def test_bad_health_or_measurement_aborts(report):
    stats = soak.Statistics(135)
    stats.add(health(100), 0)
    with pytest.raises(RuntimeError):
        stats.add(report, 60)


def test_new_drop_is_visible_in_failed_summary():
    stats = soak.Statistics(135)
    stats.add(health(100, drops=3), 0)
    with pytest.raises(RuntimeError, match="New capture drops"):
        stats.add(health(200, drops=4), 60)
    assert stats.summary()["capture_drop_delta"] == 1


@pytest.mark.parametrize("report", [health(99), health(200, source="dump-counters")])
def test_reset_or_changed_counter_source_never_produces_clean_interval_counts(report):
    stats = soak.Statistics(135)
    stats.add(health(100), 0)
    with pytest.raises(RuntimeError):
        stats.add(report, 60)
    summary = stats.summary()
    assert summary["capture_counters_consistent"] is False
    assert summary["capture_drop_delta"] is None


@pytest.mark.parametrize("routes", [[], [{"gateway": "192.0.2.1"}, {"gateway": "192.0.2.2"}],
                                    [{"gateway": "127.0.0.1"}], [{"gateway": "0.0.0.0"}],
                                    [{"gateway": "224.0.0.1"}]])
def test_ambiguous_or_non_peer_gateway_is_refused(routes):
    with pytest.raises(RuntimeError):
        soak.gateway_from_routes(routes)


def test_one_kernel_selected_gateway_is_accepted():
    assert soak.gateway_from_routes([{"gateway": "192.168.50.1"}]) == "192.168.50.1"


def test_suspend_detection_uses_difference_between_boot_and_monotonic_clocks(monkeypatch):
    monkeypatch.setattr(soak, "boot_clock", lambda: 1000)
    monkeypatch.setattr(soak.time, "monotonic", lambda: 900)
    assert soak.suspend_delta(100) == 0
    assert soak.suspend_delta(90) == 10


@pytest.mark.parametrize("value", ["0", "nan", "inf", "73"])
def test_hours_are_bounded_before_host_access(value):
    with pytest.raises(argparse.ArgumentTypeError):
        soak.hours_value(value)


@pytest.mark.parametrize("value", ["4", "301"])
def test_sampling_interval_is_bounded(value):
    with pytest.raises(argparse.ArgumentTypeError):
        soak.interval_value(value)


def test_unprivileged_guard_precedes_gateway_or_installed_health_access(monkeypatch, capsys):
    monkeypatch.setattr(soak.os, "geteuid", lambda: 1000)
    monkeypatch.setattr(soak, "observe", lambda *args: pytest.fail("unexpected host access"))
    assert soak.main(["--hours", "24"]) == 1
    assert json.loads(capsys.readouterr().out)["status"] == "refused"


def test_only_owned_heartbeat_is_stopped():
    signals = []
    process = SimpleNamespace(poll=lambda: None, send_signal=signals.append,
                              wait=lambda timeout: None)
    soak.stop_heartbeat(process)
    assert signals == [soak.signal.SIGINT]


def simulated_observer(tmp_path, monkeypatch, fail_second=False):
    from meercata import health as health_module
    from meercata import health_config
    monkeypatch.setattr(soak.sys, "path", list(soak.sys.path))
    config = SimpleNamespace(mode="ids", interface="wlan0", systemd_unit="suricata.service")
    monkeypatch.setattr(health_config, "load_health_config", lambda _: config)
    clock = {"boot": 1000.0, "monotonic": 900.0}
    monkeypatch.setattr(soak, "boot_clock", lambda: clock["boot"])
    monkeypatch.setattr(soak.time, "monotonic", lambda: clock["monotonic"])
    def advance(seconds):
        clock["boot"] += seconds
        clock["monotonic"] += seconds
    monkeypatch.setattr(soak.time, "sleep", advance)
    count = [0]
    def report():
        count[0] += 1
        value = health(100 + int(clock["boot"]), cpu=None if count[0] == 1 else 2)
        if fail_second and count[0] == 2:
            value = health(2000, status="critical")
        return SimpleNamespace(to_dict=lambda: value)
    service = SimpleNamespace(collect=report)
    monkeypatch.setattr(health_module.HealthService, "from_paths", lambda _: service)
    identity = {"ActiveState": "active", "SubState": "running", "MainPID": "42",
                "InvocationID": "fixed", "NRestarts": "0"}
    monkeypatch.setattr(soak, "sensor_identity", lambda _: identity.copy())
    monkeypatch.setattr(soak, "snapshot", lambda _: {"sensor": identity.copy(), "boot_id": "same"})
    directory = tmp_path / "run"
    directory.mkdir()
    monkeypatch.setattr(soak.tempfile, "mkdtemp", lambda **kwargs: str(directory))
    commands = []
    def local_command(argv, **kwargs):
        commands.append(argv)
        return '[{"gateway":"192.168.50.1"}]' if argv[0].endswith("/ip") else ""
    monkeypatch.setattr(soak, "command", local_command)
    state = {"stopped": False, "signals": [], "argv": None}
    class Heartbeat:
        pid = 12345
        def poll(self):
            return 0 if state["stopped"] else None
        def send_signal(self, kind):
            state["signals"].append(kind)
            state["stopped"] = True
        def wait(self, timeout):
            return 0
    def start(argv, **kwargs):
        state["argv"] = argv
        return Heartbeat()
    monkeypatch.setattr(soak.subprocess, "Popen", start)
    return state, directory, commands


def test_simulated_full_day_lifecycle_preserves_report_and_stops_heartbeat(tmp_path, monkeypatch):
    state, directory, commands = simulated_observer(tmp_path, monkeypatch)
    report = soak.observe(24, 60)
    assert report["status"] == "ids-health-soak-passed"
    assert report["summary"]["health_reports"] == 1441
    assert report["summary"]["observed_window_seconds"] >= 86400
    assert report["heartbeat_stopped"] and report["snapshot_unchanged"]
    assert state["signals"] == [soak.signal.SIGINT]
    assert state["argv"][state["argv"].index("-c") + 1] == "8643"
    assert state["argv"][state["argv"].index("-w") + 1] == "86460"
    assert json.loads((directory / "report.json").read_text())["status"] == report["status"]
    assert len((directory / "health.jsonl").read_text().splitlines()) == 1441
    assert not any("stop" in argv or "start" in argv for argv in commands)


def test_failed_health_lifecycle_stops_only_heartbeat_and_keeps_failure_report(tmp_path, monkeypatch):
    state, directory, commands = simulated_observer(tmp_path, monkeypatch, fail_second=True)
    report = soak.observe(24, 60)
    assert report["status"] == "ids-health-soak-failed"
    assert report["heartbeat_stopped"] and state["stopped"]
    assert "Health left" in report["error"]
    assert json.loads((directory / "report.json").read_text())["status"] == report["status"]
    assert len((directory / "health.jsonl").read_text().splitlines()) == 2
    assert not any("stop" in argv or "start" in argv for argv in commands)
