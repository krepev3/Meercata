from collections import Counter
import json

import pytest

from tools import qualify_ids_load_vm as qualifier


def arguments(**changes):
    values = {"confirmation": qualifier.CONFIRMATION, "image-sha512": "0" * 128,
              "package-sha256": qualifier.PACKAGE_SHA256, "rules-sha256": "a" * 64}
    values.update(changes)
    return [part for name, value in values.items() for part in ("--" + name, value)]


def test_confirmation_precedes_all_host_access(monkeypatch, capsys):
    monkeypatch.setattr(qualifier, "platform_guard", lambda *args: pytest.fail("confirmation did not guard the host"))
    assert qualifier.main(arguments(confirmation="wrong")) == 1
    assert "confirmation" in json.loads(capsys.readouterr().out)["error"]


def test_image_guard_precedes_package_and_rule_access(monkeypatch, capsys):
    monkeypatch.setattr(qualifier.support, "installed", lambda *args: pytest.fail("image guard did not precede package reads"))
    assert qualifier.main(arguments()) == 1
    assert "identity is invalid" in json.loads(capsys.readouterr().out)["error"]


def test_unqualified_package_refused_before_package_files_or_network(monkeypatch, capsys):
    monkeypatch.setattr(qualifier, "platform_guard", lambda *args: {})
    monkeypatch.setattr(qualifier.support, "installed", lambda *args: pytest.fail("unqualified package reached filesystem"))
    assert qualifier.main(arguments(**{"package-sha256": "b" * 64})) == 1
    assert "revision-2 artifact" in json.loads(capsys.readouterr().out)["error"]


@pytest.mark.parametrize("value", ["../rules", "A" * 64, "a" * 63])
def test_rules_digest_validation_precedes_snapshot_reads(monkeypatch, value):
    monkeypatch.setattr(qualifier, "digest", lambda _: pytest.fail("snapshot read preceded canonical digest validation"))
    with pytest.raises(ValueError, match="canonical"):
        qualifier.verify_rules(value)


def test_packet_loss_and_oracle_miss_are_distinct_from_injector_limit():
    clean = qualifier.assessment(1000, 1000, 1000, 0, {"7": 3}, Counter({"7": 3}), 1000, 999)
    assert clean["status"] == "clean" and clean["undecoded_packets"] == 0
    slow = qualifier.assessment(1000, 1000, 1000, 0, {"7": 3}, {"7": 3}, 1000, 500)
    assert slow["status"] == "injector-limited" and slow["capture_accounting_clean"]
    loss = qualifier.assessment(1000, 1000, 900, 100, {"7": 3}, {"7": 2}, 1000, 999)
    assert loss["status"] == "degraded" and loss["undecoded_percent_of_sent"] == 10
    assert loss["primary_alert_mismatches"] == {"7": {"expected": 3, "observed": 2}}


@pytest.mark.parametrize("sent,received,decoded", [(0, 0, 0), (100, 101, 100), (100, 100, 101), (100, 100, -1)])
def test_contaminated_or_empty_packet_counters_cannot_produce_capacity_claim(sent, received, decoded):
    with pytest.raises(ValueError):
        qualifier.assessment(sent, received, decoded, 0, {}, {}, 100, 100)


def test_tcpreplay_uses_reported_rate_and_refuses_injection_errors():
    text = 'Actual: 1000 packets (64000 bytes) sent in 10.000 seconds\nFailed packets: 0\n'
    value = qualifier.parse_replay(text)
    assert value['achieved_pps'] == 100 and value['achieved_l2_mbps'] == .0512
    with pytest.raises(ValueError, match='injection'):
        qualifier.parse_replay(text.replace('Failed packets: 0', 'Failed packets: 1'))
    with pytest.raises(ValueError, match='actual'):
        qualifier.parse_replay('Rated: 1000 pps')


def test_counter_settling_does_not_accept_short_stale_worker_plateau(monkeypatch):
    now = [0.0]
    monkeypatch.setattr(qualifier.time, 'monotonic', lambda: now[0])
    monkeypatch.setattr(qualifier.time, 'sleep', lambda duration: now.__setitem__(0, now[0] + duration))
    monkeypatch.setattr(qualifier, 'latest_stats', lambda _: {
        'timestamp': str(int(now[0])), 'counters': {'decoder.pkts': 0 if now[0] < 3 else 1000}})
    result = qualifier.quiet_stats(0)
    assert result['counters']['decoder.pkts'] == 1000
    assert now[0] >= 7
