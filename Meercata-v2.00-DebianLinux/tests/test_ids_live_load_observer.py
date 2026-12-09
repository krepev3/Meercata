import json
from types import SimpleNamespace

import pytest

from tools import observe_ids_load_oracles_vm as observer


def args(confirmation=observer.CONFIRMATION, package=None):
    return ['--confirmation', confirmation, '--image-sha512', '0' * 128,
            '--package-sha256', package or observer.load.PACKAGE_SHA256]


def test_confirmation_guards_read_only_observer_access(monkeypatch, capsys):
    monkeypatch.setattr(observer.load, 'platform_guard', lambda *args: pytest.fail('read preceded confirmation'))
    assert observer.main(args('wrong')) == 1
    assert 'confirmation' in json.loads(capsys.readouterr().out)['error']


def test_observer_rejects_unknown_image_before_reading_package(monkeypatch, capsys):
    monkeypatch.setattr(observer.load.support, 'installed', lambda *args: pytest.fail('image guard was bypassed'))
    assert observer.main(args()) == 1
    assert 'identity is invalid' in json.loads(capsys.readouterr().out)['error']


def test_observer_rejects_unqualified_package_before_observation(monkeypatch, capsys):
    monkeypatch.setattr(observer.load, 'platform_guard', lambda *args: {})
    monkeypatch.setattr(observer.load.support, 'installed', lambda *args: pytest.fail('unqualified artifact was read'))
    assert observer.main(args(package='b' * 64)) == 1
    assert 'unqualified package' in json.loads(capsys.readouterr().out)['error']


@pytest.mark.parametrize('active_at_completion', [True, False])
def test_oracle_observation_requires_live_sensor_not_shutdown_flush(monkeypatch, active_at_completion):
    monkeypatch.setattr(observer.socket, 'gethostname', lambda: 'meercata-ids-load-vm')
    monkeypatch.setattr(observer.load, 'PROFILES', (('100pps', 100, 1),))
    monkeypatch.setattr(observer.load, 'EVE', SimpleNamespace(exists=lambda: True, stat=lambda: SimpleNamespace(st_size=0)))
    states = iter([{'MainPID': '7', 'ActiveState': 'active'},
                   {'MainPID': '7' if active_at_completion else '0',
                    'ActiveState': 'active' if active_at_completion else 'inactive'}])
    replays = iter([{99: '100pps'}, {}])
    monkeypatch.setattr(observer.load.support, 'service', lambda _: next(states))
    monkeypatch.setattr(observer, 'replay_processes', lambda: next(replays))
    monkeypatch.setattr(observer.time, 'sleep', lambda _: None)
    monkeypatch.setattr(observer.load, 'iter_eve', lambda *args: (
        (n, {'event_type': 'alert', 'alert': {'signature_id': sid}})
        for n, sid in enumerate(observer.load.packets.ORACLE_SIDS)))
    if active_at_completion:
        proof = observer.observe()
        assert len(proof) == 1 and proof[0]['before_shutdown']
        assert len(proof[0]['primary_alert_counts']) == 5
    else:
        with pytest.raises(RuntimeError, match='without observed live oracle'):
            observer.observe()
