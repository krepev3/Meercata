import io
import json
import secrets
from types import SimpleNamespace
from unittest.mock import Mock

import pytest

from meercata import capture_report as cr
from meercata.cli import main
from meercata.health_config import load_health_config
from meercata.paths import MeercataPaths


@pytest.fixture
def sensor(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.monitor_delivery_token_dir.mkdir(parents=True)
    paths.controller_config_file.write_text(
        'schema_version=1\n[health]\nmode="ids"\ninterface="eth1"\n'
        'packet_drop_warning_percent=0.5\n[monitor_delivery]\n'
        'endpoint="https://receiver.example:8443/api/honeypot/meercata/events"\n')
    paths.monitor_delivery_token_file.write_text(secrets.token_urlsafe(32))
    paths.monitor_delivery_token_file.chmod(0o640)
    return paths


def health():
    checks = [{"id": name, "status": "healthy"} for name in
              ("configuration", "service", "process", "suricata_socket", "interface")]
    checks.extend([
        {"id": "capture_mode", "status": "healthy", "observed": "AF_PACKET_DEV"},
        {"id": "capture_interface", "status": "healthy", "observed": ["eth1"]},
        {"id": "packet_loss", "status": "critical", "observed": {
            "packets": 100, "drops": 15, "percent": 15, "source": "iface-stat"}},
        {"id": "stream_gaps", "status": "degraded", "observed": {"gaps": 50}}])
    return {"checks": checks, "mode": "ids", "status": "critical", "private": "never transmit"}


@pytest.mark.parametrize("problem", ["restarted", "identity", "wrong-mode", "wrong-device", "range",
                                     "socket", "source", "unknown"])
def test_unknown_data_never_reports_zero(sensor, problem):
    report = health()
    items = {c["id"]: c for c in report["checks"]}
    first = "" if problem == "identity" else "a" * 32
    last = "b" * 32 if problem == "restarted" else first
    if problem == "wrong-mode": items["capture_mode"]["observed"] = "NFQ"
    if problem == "wrong-device": items["capture_interface"]["observed"] = ["eth0"]
    if problem == "range": items["packet_loss"]["observed"]["drops"] = 101
    if problem == "source": items["packet_loss"]["observed"]["source"] = "unknown"
    if problem == "socket": items["suricata_socket"]["status"] = "unknown"
    if problem == "unknown": items["packet_loss"]["status"] = "unknown"
    sample = cr.sample(load_health_config(sensor), report, first, last)
    assert sample["available"] is False
    assert set(sample) == {"schema_version", "interface", "available", "sampled_ms"}


@pytest.mark.parametrize("response_code,correct", [(200, True), (200, False), (302, True), (401, True), (503, True)])
def test_reports_critical_loss_via_paired_tls_without_alerts(sensor, monkeypatch, response_code, correct):
    monkeypatch.setattr(cr, "_invocation", lambda unit: "1" * 32)
    key = sensor.monitor_delivery_token_file.read_text()
    conn = Mock()
    factory = Mock(return_value=conn)
    monkeypatch.setattr(cr.http.client, "HTTPSConnection", factory)
    response = conn.getresponse.return_value
    response.status = response_code
    response.headers.get_content_type.return_value = "application/json"
    def reply(_):
        value = json.loads(conn.request.call_args.kwargs["body"])
        return json.dumps({"interface":"eth1", "sampled_ms":value["sampled_ms"] if correct else 1,
                           "status":"accepted"}).encode()
    response.read.side_effect = reply
    out, err = io.StringIO(), io.StringIO()
    svc = SimpleNamespace(collect=lambda: SimpleNamespace(to_dict=health))
    code = main(["alert-delivery", "capture-report", "--json"], paths=sensor,
                stdout=out, stderr=err, health_factory=lambda paths:svc)
    assert code == (0 if correct and response_code == 200 else 3)
    assert key not in out.getvalue() + err.getvalue()
    assert factory.call_args.args == ("receiver.example", 8443)
    assert factory.call_args.kwargs["context"].check_hostname
    conn.request.assert_called_once()
    conn.close.assert_called_once()
    assert conn.request.call_args.args == ("POST", "/api/honeypot/meercata/capture")
    assert conn.request.call_args.kwargs["headers"]["Authorization"] == "Bearer " + key
    sent = json.loads(conn.request.call_args.kwargs["body"])
    assert set(sent) == {"epoch","interface","schema_version","sampled_ms","packets","drops",
                         "source","warning","critical","available"}
    assert sent["available"] and sent["drops"] == 15 and sent["packets"] == 100
    assert sent["warning"] == 0.5 and sent["critical"] == 5
    assert sent["epoch"] != "1"*32
    assert list(sensor.monitor_delivery_token_dir.iterdir()) == [sensor.monitor_delivery_token_file]


def test_does_not_send_to_non_secops_collectors(sensor, monkeypatch):
    p = sensor.controller_config_file
    p.write_text(p.read_text().replace("/api/honeypot/meercata/events", "/collect"))
    send = Mock()
    monkeypatch.setattr(cr, "_send", send)
    with pytest.raises(cr.MonitorDeliveryError):
        cr.send_capture(sensor)
    send.assert_not_called()


@pytest.mark.parametrize("setting,expected", [(None, False), ("https://other.example/", False), ("paired", True)])
@pytest.mark.parametrize("failed", [True, False])
def test_network_opt_in_is_bound_to_exact_destination(sensor, monkeypatch, setting, expected, failed):
    data = dict(link="up", kind="ethernet", addresses=["192.0.2.17/24"],
                dns=["192.0.2.1"], gateway4="192.0.2.1", gateway6=None)
    if setting == "paired":
        setting = cr.load_delivery_config(sensor).endpoint
    monkeypatch.delenv("MEERCATA_CAPTURE_NETWORK_ENDPOINT", raising=False)
    if setting:
        monkeypatch.setenv("MEERCATA_CAPTURE_NETWORK_ENDPOINT", setting)
    monkeypatch.setattr(cr, "_invocation", lambda _: "a" * 32)
    snapshot = Mock(return_value=None if failed else data)
    monkeypatch.setattr(cr, "network_snapshot", snapshot)
    send = Mock()
    monkeypatch.setattr(cr, "_send", send)
    svc = SimpleNamespace(collect=lambda: SimpleNamespace(to_dict=health))
    status = cr.send_capture(sensor, lambda _: svc)
    payload = send.call_args.args[-1]
    assert payload["available"]
    assert "192.0.2" not in json.dumps(status)
    if expected:
        snapshot.assert_called_once_with("eth1")
        assert status["network_reported"] is not failed
    else:
        snapshot.assert_not_called()
        assert "network_reported" not in status
    if expected and not failed:
        assert payload["network"] == data
    else:
        assert "network" not in payload


def test_network_values_are_bounded_interface_only_and_use_numeric_addresses(monkeypatch):
    from meercata import capture_network as cn
    link = dict(name="eth1", state="up", ifindex=5, kind="ethernet")
    monkeypatch.setattr(cn, "interface_details", lambda name: link)
    def read(*args):
        assert args[-1] == "eth1"
        if args[0] == "/usr/bin/nmcli":
            assert args[-4:] == ("IP4.DNS,IP6.DNS", "device", "show", "eth1")
            return ("IP4.DNS[1]:192.0.2.1\nIP4.DNS[2]:192.0.2.1\nIP6.DNS[1]:fe80::1%eth1\n"
                    "IP6.DNS[2]:fe80::2%other\nIP4.DNS[3]:invalid\nGENERAL.CONNECTION:private\n")
        assert args[:2] == ("/usr/sbin/ip", "-j")
        if "address" in args:
            return json.dumps([dict(ifname="eth1", ifindex=5, address="private", addr_info=[
                dict(local="192.0.2.10", prefixlen=24), dict(local="fe80::2", prefixlen=64),
                dict(local="2001:db8::3", prefixlen=64, tentative=True),
                dict(local="2001:db8::4", prefixlen=64), dict(local="2001:db8::5", prefixlen=64),
                dict(local="invalid", prefixlen=24)])])
        if "-4" in args:
            return json.dumps([dict(dst="default", gateway="192.0.2.254", metric=200),
                               dict(dst="default", gateway="192.0.2.1", metric=100),
                               dict(dst="default", gateway="192.0.2.2", dev="other")])
        return '[{"dst":"default","gateway":"fe80::1"}]'
    monkeypatch.setattr(cn, "_read", read)
    assert cn.network_snapshot("eth1") == dict(
        link="up", kind="ethernet", addresses=["192.0.2.10/24", "2001:db8::4/64", "2001:db8::5/64"],
        dns=["192.0.2.1", "fe80::1"], gateway4="192.0.2.1", gateway6="fe80::1")
    monkeypatch.setattr(cn, "interface_details", Mock(side_effect=[link, {**link, "ifindex": 9}]))
    assert cn.network_snapshot("eth1") is None


def test_unavailable_helpers_and_invalid_interface(monkeypatch):
    from meercata import capture_network as cn
    runner = Mock(side_effect=FileNotFoundError)
    monkeypatch.setattr(cn, "CommandRunner", runner)
    assert cn.network_snapshot("--help") is None
    assert cn.network_snapshot("../eth1") is None
    runner.assert_not_called()
    monkeypatch.setattr(cn, "interface_details", lambda _: dict(state="down", ifindex=5, kind="wifi"))
    assert cn.network_snapshot("wlan0") == dict(link="down", kind="wifi", addresses=None, dns=None,
                                              gateway4=None, gateway6=None)
