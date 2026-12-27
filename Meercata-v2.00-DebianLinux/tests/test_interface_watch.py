"""Read-only route observation and stability across changes in Linux link identity."""
from __future__ import annotations

import io
import json
from pathlib import Path
import subprocess
import sys

import pytest

from meercata import cli
from meercata.errors import IdsOperationError
from meercata.interface_watch import InterfaceWatch
from meercata.paths import MeercataPaths


def configure(paths, name="eth1", mode="ids"):
    paths.controller_config_file.write_text(
        f'schema_version=1\n[health]\nmode="{mode}"\ninterface="{name}"\n'
    )


@pytest.fixture
def network(tmp_path, monkeypatch):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    configure(paths)
    root = tmp_path / "sys"
    for index, name in enumerate(("eth1", "wlan0", "eth0", "docker0"), 1):
        link = root / name
        link.mkdir(parents=True)
        if name != "docker0":
            (link / ("wireless" if name == "wlan0" else "device")).mkdir()
        for key, value in {"ifindex": index, "operstate": "up", "type": 1,
                           "carrier": 1, "carrier_changes": 2}.items():
            (link / key).write_text(str(value))
    routes = {"ipv4": "eth1", "ipv6": "eth1"}
    clock = [100.0]
    monkeypatch.setattr("meercata.interface_watch.time.clock_gettime", lambda _: clock[0])

    def route(family, uid):
        value = routes[family]
        if value in {"unavailable", "ambiguous", "no-route"}:
            return {"status": value}
        return {"status": "route", "interface": value}

    watch = InterfaceWatch(paths, root=root, route_reader=route)

    def at(when, name=None):
        if name:
            routes.update(ipv4=name, ipv6=name)
        clock[0] = 100.0 + when
        return watch.sample()

    return watch, routes, at


def test_switch_is_reported_without_any_controller_or_queue_write(network):
    watch, routes, at = network
    config = watch.paths.controller_config_file
    before = (config.read_bytes(), config.stat().st_mtime_ns)
    assert at(0)["status"] == "matched"
    for when in (5, 10, 15):
        assert at(when, "wlan0")["status"] == "settling"
    result = at(20)
    assert result["status"] == "stable-mismatch" and result["exit_code"] == 1
    assert (result["candidate_samples"], result["candidate_seconds"]) == (4, 15)
    assert result["observation_only"] and result["target"]["kind"] == "wifi"
    assert result["configured_interface"] == "eth1" and result["detected_interface"] == "wlan0"
    assert "plan_sha256" not in result
    assert at(25)["status"] == "stable-mismatch"
    assert at(30, "eth1")["status"] == "matched"
    assert (config.read_bytes(), config.stat().st_mtime_ns) == before
    for path in (watch.paths.run_dir, watch.paths.log_dir, watch.paths.state_dir):
        assert not path.exists()


@pytest.mark.parametrize("lookup,expected", [
    ("no-route", "no-connection"), ("ambiguous", "ambiguous"),
    ("unavailable", "unavailable"), ("tun0", "unsupported"),
    ("docker0", "unsupported"), ("lo", "unsupported"), ("../sys", "unsupported"),
])
def test_hold_discards_prior_candidate(network, lookup, expected):
    watch, routes, at = network
    at(0, "wlan0")
    at(5)
    at(10)
    held = at(15, lookup)
    assert held["status"] == expected
    assert held["candidate_samples"] == 0
    assert held["exit_code"] == (3 if lookup == "unavailable" else 1)
    assert at(20, "wlan0")["candidate_samples"] == 1


def test_families_must_agree_and_missing_route_differs_from_lookup_failure(network):
    watch, routes, at = network
    routes["ipv6"] = "wlan0"
    assert at(0)["status"] == "ambiguous"
    routes["ipv4"] = "no-route"
    assert at(5)["status"] == "settling"
    at(10)
    at(15)
    assert at(20)["status"] == "stable-mismatch"
    routes["ipv4"] = "wlan0"
    assert at(25)["candidate_samples"] == 1
    routes["ipv4"] = "unavailable"
    assert at(30)["status"] == "unavailable"


@pytest.mark.parametrize("key,value,expected", [
    ("ifindex", "44", "settling"), ("carrier_changes", "4", "settling"),
    ("carrier", "0", "no-connection"), ("operstate", "down", "no-connection"),
    ("carrier_changes", "-1", "unsupported"), ("carrier", "abc", "unsupported"),
    ("type", "772", "unsupported"), ("ifindex", "0", "unsupported"),
])
def test_recheck_physical_link_before_stable_mismatch(network, key, value, expected):
    watch, _, at = network
    at(0, "wlan0")
    at(5)
    at(10)
    (watch.root / "wlan0" / key).write_text(value)
    row = at(15)
    assert row["status"] == expected
    assert row["candidate_seconds"] == 0


def test_configured_interface_recreated_under_same_name_requires_review(network):
    watch, _, at = network
    assert at(0)["status"] == "matched"
    assert at(5, "no-route")["status"] == "no-connection"
    (watch.root / "eth1" / "ifindex").write_text("22")
    assert at(10, "eth1")["status"] == "link-replaced"
    assert at(15)["status"] == "link-replaced"
    configure(watch.paths, "wlan0")
    assert at(20, "wlan0")["status"] == "matched"


def test_restarts_settling_on_target_config_and_time_discontinuities(network):
    watch, _, at = network
    for seconds in (0, 5, 10):
        at(seconds, "wlan0")
    assert at(15, "eth0")["candidate_samples"] == 1
    at(20)
    at(25)
    configure(watch.paths, "wlan0")
    assert at(30)["candidate_samples"] == 1
    at(35)
    assert at(355)["candidate_samples"] == 1
    assert at(350)["candidate_samples"] == 1
    assert at(350)["candidate_samples"] == 1
    configure(watch.paths, mode="ips")
    with pytest.raises(IdsOperationError, match="passive IDS"):
        at(355)


def test_minimum_samples_still_required_at_slow_interval(network):
    watch, _, at = network
    watch.interval = 10
    at(0, "eth0")
    assert at(15)["status"] == "settling"
    assert at(25)["status"] == "stable-mismatch"


def test_cli_stream_read_only_and_flushes_before_sleep(network, monkeypatch):
    watch, routes, _ = network
    output, errors = io.StringIO(), io.StringIO()
    monkeypatch.setattr(cli, "InterfaceWatch", lambda paths, interval: watch)
    steps = []

    def sleep(seconds):
        steps.append(seconds)
        assert len(output.getvalue().splitlines()) == len(steps)
        routes.update(ipv4="eth0", ipv6="wlan0")

    code = cli.main(["ids", "watch-interface", "--json", "--count", "2"], paths=watch.paths,
                    ids_factory=lambda _: pytest.fail("unexpected IDS helper access"),
                    stdout=output, stderr=errors, sleeper=sleep)
    assert code == 1 and not errors.getvalue() and steps == [5]
    reports = [json.loads(line) for line in output.getvalue().splitlines()]
    assert [r["status"] for r in reports] == ["matched", "ambiguous"]
    assert all(r["schema_version"] == 1 and r["observation_only"] for r in reports)


def test_cli_interruption_and_unavailable_route(network, monkeypatch):
    watch, routes, _ = network
    monkeypatch.setattr(cli, "InterfaceWatch", lambda paths, interval: watch)

    def stop(_):
        raise KeyboardInterrupt

    stdout = io.StringIO()
    assert cli.main(["ids", "watch-interface"], stdout=stdout, sleeper=stop) == 130
    assert "Observation only" in stdout.getvalue() and "MATCHED" in stdout.getvalue()
    routes["ipv4"] = "unavailable"
    assert cli.main(["ids", "watch-interface", "--count", "1"], stdout=stdout, sleeper=stop) == 3


def test_cli_rejects_bad_config_and_nonpositive_count_before_lookup(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    args = ["ids", "watch-interface", "--count"]
    errors = io.StringIO()
    assert cli.main(args + ["0"], paths=paths, stderr=errors) == 2
    assert cli.main(args + ["1"], paths=paths, stderr=errors) == 3
    assert "cannot read controller configuration" in errors.getvalue()
    paths.config_dir.mkdir(parents=True)
    configure(paths, mode="ips")
    assert cli.main(args + ["1"], paths=paths, stderr=errors) == 3
    assert "passive IDS" in errors.getvalue()


@pytest.mark.parametrize("extra", [["--apply"], ["--plan", "a"*64], ["--auto"], ["--interval", "0"],
                                   ["--interval", "11"], ["--interval", "nan"], ["--count", "1.5"]])
def test_cli_rejects_mutations_and_invalid_intervals(extra):
    with pytest.raises(SystemExit) as exc:
        cli.main(["ids", "watch-interface", *extra])
    assert exc.value.code == 2


def test_real_dual_stack_route_transitions_in_disposable_namespace():
    if not all(Path(p).is_file() for p in ("/usr/bin/unshare", "/usr/sbin/ip")):
        pytest.skip("requires Linux unshare and iproute2")
    probe = subprocess.run(["/usr/bin/unshare", "--user", "--map-root-user", "--net", "--",
                            "/usr/bin/true"], capture_output=True, timeout=10)
    if probe.returncode:
        pytest.skip("unprivileged network namespaces are unavailable")
    tool = Path(__file__).resolve().parents[1] / "tools/qualify_ids_interface_watch.py"
    result = subprocess.run([sys.executable, "-I", "-B", str(tool)], capture_output=True,
                            text=True, timeout=75)
    assert result.returncode == 0, result.stderr
    report = json.loads(result.stdout)
    assert report["controller_files_unchanged"]
    assert [row["status"] for row in report["checks"]] == [
        "no-connection", "matched", "ambiguous", "settling", "settling",
        "settling", "stable-mismatch", "no-connection", "matched",
    ]
