import json

import pytest

from meercata.models import CommandResult
from meercata.network_interfaces import detect_os_connection, read_os_route


def details(name):
    return {"name": name, "state": "up", "ifindex": 2 if name == "eth0" else 3,
            "kind": "wifi" if name == "wlan0" else "ethernet"}


def detect(ipv4, ipv6, **kwargs):
    values = {"ipv4": ipv4, "ipv6": ipv6}
    return detect_os_connection(uid=1000, route_reader=lambda family, uid: values[family],
                                interface_reader=kwargs.get("reader", details))


def route(name):
    return {"status": "route", "interface": name}


@pytest.mark.parametrize("device", ["wlan0", "eth0"])
def test_os_routing_decides_between_connected_wifi_and_ethernet(device):
    value = detect(route(device), route(device))
    assert value["status"] == "detected"
    assert value["interface"] == device
    assert value["target"] == details(device)


@pytest.mark.parametrize("family", ["ipv4", "ipv6"])
def test_single_available_address_family_can_select_connection(family):
    values = {"ipv4": {"status": "no-route"}, "ipv6": {"status": "no-route"}}
    values[family] = route("wlan0")
    value = detect(values["ipv4"], values["ipv6"])
    assert value["interface"] == "wlan0"


@pytest.mark.parametrize("ipv4,ipv6,status", [
    (route("eth0"), route("wlan0"), "ambiguous"),
    ({"status": "ambiguous"}, route("wlan0"), "ambiguous"),
    ({"status": "unavailable"}, route("wlan0"), "unavailable"),
    ({"status": "no-route"}, {"status": "no-route"}, "no-connection"),
])
def test_ambiguous_or_unavailable_routing_never_guesses(ipv4, ipv6, status):
    value = detect(ipv4, ipv6)
    assert value["status"] == status
    assert value["interface"] is None
    assert value["reason"]


def test_disconnected_or_unsupported_tunnel_is_not_silently_replaced_with_another_nic():
    from meercata.errors import IdsOperationError

    def tunnel(name):
        raise IdsOperationError("unsupported tunnel")

    assert detect(route("tun0"), {"status": "no-route"}, reader=tunnel)["status"] == "unsupported"
    value = detect(route("eth0"), route("eth0"), reader=lambda name: {**details(name), "state": "down"})
    assert value["status"] == "no-connection"


def lookup(selected, fib, *, code=0, stderr="", timed_out=False, truncated=False):
    calls = []

    class Runner:
        def __init__(self, commands, **kwargs):
            self.commands = commands
            assert kwargs["max_output_bytes"] == 64 * 1024

        def run(self, name):
            definition = self.commands[name]
            calls.append(definition.argv)
            value = fib if definition.argv[-1] == "fibmatch" else selected
            output = json.dumps(value) if not isinstance(value, str) else value
            return CommandResult(name, definition.argv, code, output, stderr, timed_out,
                                 truncated, False, "2026-12-09T00:00:00Z", 0.01)

    return read_os_route("ipv4", 1234, runner_factory=Runner), calls


def test_route_lookup_is_bounded_fixed_argv_uses_callers_uid_and_inspects_fib():
    value, calls = lookup([{"dev": "eth0"}], [{"dev": "eth0", "metric": 100}])
    assert value == route("eth0")
    assert calls == [("/usr/sbin/ip", "-j", "-4", "route", "get", "1.1.1.1", "uid", "1234"),
                     ("/usr/sbin/ip", "-j", "-4", "route", "get", "1.1.1.1", "uid", "1234", "fibmatch")]


@pytest.mark.parametrize("fib,status", [
    ([{"nexthops": [{"dev": "eth0"}, {"dev": "wlan0"}]}], "ambiguous"),
    ([{"nhid": 22, "dev": "eth0"}], "ambiguous"),
    ([{"dev": "wlan0"}], "unavailable"),
    ([{"nexthops": [{"dev": ["invalid"]}]}], "unavailable"),
    ([{"type": "blackhole", "dev": "eth0"}], "unavailable"),
    ({"dev": "eth0"}, "unavailable"),
    ([], "unavailable"),
])
def test_multipath_malformed_and_changed_fib_are_refused(fib, status):
    value, _ = lookup([{"dev": "eth0"}], fib)
    assert value["status"] == status


def test_same_interface_with_multiple_gateways_is_still_one_capture_connection():
    value, _ = lookup([{"dev": "eth0"}], [{"nexthops": [{"dev": "eth0"}, {"dev": "eth0"}]}])
    assert value == route("eth0")


@pytest.mark.parametrize("kwargs,status", [
    ({"code": 2, "stderr": "RTNETLINK answers: Network is unreachable"}, "no-route"),
    ({"code": 2, "stderr": "Address family not supported by protocol"}, "no-route"),
    ({"code": 2, "stderr": "Operation not permitted"}, "unavailable"),
    ({"code": 2, "timed_out": True, "stderr": "Network is unreachable"}, "unavailable"),
    ({"truncated": True}, "unavailable"),
])
def test_missing_routes_are_distinguished_from_command_failure(kwargs, status):
    value, _ = lookup([{"dev": "eth0"}], [{"dev": "eth0"}], **kwargs)
    assert value["status"] == status


def test_invalid_json_and_missing_ip_binary_are_unavailable():
    value, _ = lookup("invalid JSON", [])
    assert value["status"] == "unavailable"

    def missing(*args, **kwargs):
        raise FileNotFoundError("missing ip")

    assert read_os_route("ipv6", 1000, runner_factory=missing)["status"] == "unavailable"
