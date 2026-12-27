"""Reproduce the full-directory and interrupted move without touching deployed state."""
from pathlib import Path

import pytest

from meercata import monitor_delivery as d
from meercata.alert_delivery import AlertForwarder
from meercata.errors import MonitorDeliveryError
from test_alert_delivery import setup_source, outbox, Transport, alert, append
import alert_recovery_fixture as repair


def reproduce(tmp_path, monkeypatch):
    monkeypatch.setattr(d, "MAX_OUTBOX_ITEMS", 3)
    monkeypatch.setattr(d, "MAX_DEAD_LETTERS", 3)
    paths, eve = setup_source(tmp_path)
    conf = paths.controller_config_file
    conf.write_text(conf.read_text().replace("eth0", "eth1"))
    denied = d.DeliveryResult(False, False, "remote-rejected", 401)
    f = AlertForwarder(paths, outbox=outbox(paths, Transport(*[denied]*4)))
    f.collect()
    append(eve, *[alert(2, "eth1") for _ in range(3)])
    f.collect()
    assert f.outbox.deliver()["dead_lettered"] == 3
    append(eve, alert(1,"eth1"))
    f.collect()
    with pytest.raises(MonitorDeliveryError, match="dead-letter directory is full"):
        f.outbox.deliver()
    append(eve, *[alert(2,"eth1") for _ in range(3)])
    with pytest.raises(MonitorDeliveryError, match="outbox is full"):
        f.collect()
    assert f._read_state()["pending"]
    eve.rename(eve.with_suffix(".json.1"))
    append(eve, alert(3,"eth1"), alert(4,"eth1"))
    return paths


def sender(paths, transport):
    return AlertForwarder(paths,outbox=outbox(paths,transport))


def test_same_ids_retried_once_and_pending_intent_restored_across_rotation(tmp_path, monkeypatch):
    paths = reproduce(tmp_path, monkeypatch)
    sent = Transport()
    f = sender(paths,sent)
    jobs, failures, stats = repair.inventory(f)
    assert len(jobs)==6 and stats=={"401":4, "unsent":2}
    assert len(failures)==4
    first = repair.first_alert(f,jobs)
    assert sent.ids == [first]
    assert repair.remaining_alerts(sender(paths,sent),jobs,first)==6
    assert sorted(sent.ids)==sorted(jobs)
    conf = paths.controller_config_file
    conf.write_text(conf.read_text().replace("max_priority = 2","max_priority = 3"))
    result = repair.catch_up(sender(paths,sent))
    assert result["gap_count"]==0 and result["sequence"]==8 and result["health"]=="healthy"
    assert len(result["ids"])==2 and sent.ids[6:]==result["ids"]
    assert len(set(sent.ids))==8 and len(d._read_receipts(Path(result["archives"][0])))==6


def test_bad_transport_preserves_all_events_and_stops_immediately(tmp_path,monkeypatch):
    paths = reproduce(tmp_path,monkeypatch)
    sent = Transport(d.DeliveryResult(False, True, "transport-error"))
    f=sender(paths,sent)
    jobs, _, _=repair.inventory(f)
    with pytest.raises(repair.Review,match="HTTPS delivery stopped"):
        repair.first_alert(f,jobs)
    assert len(sent.ids)==1
    assert f.status()["delivery"]["pending"]==3
    assert f.status()["delivery"]["dead_letters"]==3
    assert f._read_state()["pending"]


def test_wrong_failure_class_cannot_be_retried(tmp_path,monkeypatch):
    paths = reproduce(tmp_path,monkeypatch)
    f=sender(paths,Transport())
    receipts=f.outbox.locations.receipts_file
    receipts.write_text(receipts.read_text().replace('"http_status":401','"http_status":422'))
    with pytest.raises(repair.Review,match="Unexpected failure class"):
        repair.inventory(f)


def test_policy_preserves_other_settings():
    config=b'schema_version=1\n[health]\ninterface="eth1"\n[monitor_delivery]\nendpoint="https://example.test/"\n'
    packaged=(Path(__file__).resolve().parents[1]/"packaging/logrotate.d/meercata-monitor").read_bytes()
    rotation=packaged.replace(b"daily\n    maxsize 1M", b"weekly\n    size 4M")
    revised, rules=repair.policy(config,rotation)
    assert b"max_priority = 3" in revised and b"batch_size = 60" in revised
    assert rules.split(b"/var/log/meercata/alerts/")[0]==rotation.split(b"/var/log/meercata/alerts/")[0]
    assert b"daily\n    maxsize 1M" in rules
    assert rules==packaged
    with pytest.raises(repair.Review):
        repair.policy(revised,rules)


def test_older_exhausted_transport_retry_can_precede_accepted_history(tmp_path):
    paths, eve = setup_source(tmp_path)
    conf = paths.controller_config_file
    conf.write_text(conf.read_text().replace("eth0", "eth1"))
    now = [1_800_000_000]
    failure = d.DeliveryResult(False, True, "transport-error")
    tx = Transport(*[failure]*8)
    f = AlertForwarder(paths, outbox=outbox(paths, tx, clock=lambda:now[0]))
    f.collect()
    state = f._read_state()
    state["sequence"] = 3249
    f._save(state)
    append(eve, alert(2, "eth1"))
    f.collect()
    for _ in range(8):
        f.outbox.deliver()
        now[0] += 4000
    append(eve, alert(1, "eth1"))
    f.collect()
    assert f.outbox.deliver()["delivered"] == 1
    append(eve, alert(2, "eth1"))
    f.collect()
    jobs, rejected, stats = repair.inventory(f)
    assert sorted(jobs.values()) == [3250,3252]
    assert len(rejected) == 1 and stats == {"transport-error":1, "unsent":1}
