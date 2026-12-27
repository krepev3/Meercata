from io import StringIO
import json
import os
import secrets
import stat
import tomllib

import pytest

from meercata import pairing
from meercata.cli import main
from meercata.errors import MonitorDeliveryError
from meercata.paths import MeercataPaths


class Terminal(StringIO):
    def isatty(self):
        return True


URL = 'https://secops.example.test/api/honeypot/meercata/events'


@pytest.fixture
def sensor(tmp_path, monkeypatch):
    paths = MeercataPaths.isolated(tmp_path)
    paths.monitor_delivery_token_dir.mkdir(parents=True)
    paths.config_dir.chmod(0o755)
    paths.monitor_delivery_token_dir.chmod(0o750)
    paths.controller_config_file.write_text('schema_version=1\n[health]\nmode="ids"\ninterface="eth1"\n'
                                            '[monitor_delivery]\nendpoint='+json.dumps(URL)+'\n')
    paths.controller_config_file.chmod(0o644)
    paths.monitor_delivery_token_file.write_text(secrets.token_urlsafe(32)+'\n')
    paths.monitor_delivery_token_file.chmod(0o640)
    monkeypatch.setattr(pairing.time, 'sleep', lambda duration:None)
    return paths


def test_root_interactive_guard_precedes_credential_access(monkeypatch, tmp_path):
    monkeypatch.setattr(pairing.os,'geteuid',lambda:1000)
    err = StringIO()
    assert main(['alert-delivery','pair'],paths=MeercataPaths.isolated(tmp_path),stderr=err) == 3
    assert "root terminal" in err.getvalue()
    monkeypatch.setattr(pairing.os,'geteuid',lambda:0)
    assert main(['alert-delivery','pair'],stdin=StringIO('yes\n'),stdout=StringIO(),stderr=err)==3
    assert 'interactive' in err.getvalue()


@pytest.mark.parametrize('choice', ['n',''])
def test_cancel_keeps_original_without_sending(sensor,monkeypatch,choice):
    before=sensor.monitor_delivery_token_file.read_bytes()
    monkeypatch.setattr(pairing,'probe',lambda *a:pytest.fail("unexpected contact"))
    output=Terminal()
    assert pairing._pair(sensor,'generate',Terminal('pilot\n'+choice+'\n'),output)==0
    assert sensor.monitor_delivery_token_file.read_bytes()==before
    assert before.strip().decode() not in output.getvalue()
    assert not (sensor.monitor_delivery_token_dir/pairing.PENDING).exists()


def test_pair_interrupt_resume_and_activate_only_after_remote_confirmation(sensor,monkeypatch):
    before=sensor.monitor_delivery_token_file.read_bytes()
    pending=sensor.monitor_delivery_token_dir/pairing.PENDING
    config=sensor.controller_config_file.read_bytes()
    calls=[]
    def probe(c,key,iface,name=None):
        assert iface=='eth1' and name in ('pilot',None)
        assert sensor.monitor_delivery_token_file.read_bytes()==before
        assert stat.S_IMODE(pending.stat().st_mode)==0o600
        calls.append(key)
        if len(calls)==2:
            raise MonitorDeliveryError('offline')
        return {'sensor':'pilot','status':'waiting' if len(calls)==1 else 'verified' if len(calls)==3 else 'active'}
    monkeypatch.setattr(pairing,'probe',probe)
    with pytest.raises(MonitorDeliveryError,match='offline'):
        pairing._pair(sensor,'generate',Terminal('pilot\ny\n'),Terminal())
    output=Terminal()
    assert pairing._pair(sensor,'resume',Terminal('y\n'),output)==0
    assert len(set(calls))==1 and len(calls)==5 and calls[0] in output.getvalue()
    assert not pending.exists() and not sensor.state_dir.exists()
    assert sensor.controller_config_file.read_bytes()==config
    assert sensor.monitor_delivery_token_file.read_text().strip()==calls[0]
    assert stat.S_IMODE(sensor.monitor_delivery_token_file.stat().st_mode)==0o640


def test_active_connection_no_delivery_no_key_output(sensor,monkeypatch):
    original=sensor.monitor_delivery_token_file.read_text().strip()
    def probe(config,token,interface):
        assert token==original and interface=='eth1'
        return {'sensor':'pilot'}
    monkeypatch.setattr(pairing,'probe',probe)
    out=Terminal()
    assert pairing._pair(sensor,'test',Terminal(),out)==0
    assert original not in out.getvalue() and 'pilot' in out.getvalue()
    assert not sensor.state_dir.exists()


@pytest.mark.parametrize('endpoint',['http://local/api/honeypot/meercata/events','https://foo.example/events',
                                     URL+'?key=x',URL+'#secret','https://user:pwd@example.test/api/honeypot/meercata/events'])
def test_reject_endpoint_before_secret_is_created(sensor,endpoint):
    with pytest.raises(MonitorDeliveryError):
        pairing._pair(sensor,'configure',Terminal('pilot\n'+endpoint+'\ny\n'),Terminal())
    assert not (sensor.monitor_delivery_token_dir/pairing.PENDING).exists()


@pytest.mark.parametrize('initial',[True,False])
def test_new_endpoint_stages_an_independent_key_and_switches_after_verification(sensor,monkeypatch,initial):
    if initial:
        sensor.controller_config_file.write_text(sensor.controller_config_file.read_text().split('[monitor_delivery]')[0])
        sensor.monitor_delivery_token_file.unlink()
    old=sensor.controller_config_file.read_bytes()
    new=URL.replace('secops','new')
    def probe(config,token,*args):
        assert config.endpoint==new and sensor.controller_config_file.read_bytes()==old
        assert not sensor.monitor_delivery_token_file.exists() or sensor.monitor_delivery_token_file.read_text().strip()!=token
        return {'status':'active','sensor':'pilot'}
    monkeypatch.setattr(pairing,'probe',probe)
    pairing._pair(sensor,'configure',Terminal('pilot\n'+new+'\ny\n'),Terminal())
    assert pairing.load_delivery_config(sensor).endpoint==new
    assert pairing.load_delivery_config(sensor).token_file.exists()
    assert tomllib.loads(sensor.controller_config_file.read_text())['health']['interface']=='eth1'


def test_changed_settings_block_key_activation(sensor,monkeypatch):
    before=sensor.monitor_delivery_token_file.read_bytes()
    def probe(*args):
        with sensor.controller_config_file.open('a') as file:
            file.write('# updated by another operator\n')
        return {'status':'active','sensor':'pilot'}
    monkeypatch.setattr(pairing,'probe',probe)
    with pytest.raises(MonitorDeliveryError,match='changed'):
        pairing._pair(sensor,'generate',Terminal('pilot\ny\n'),Terminal())
    assert sensor.monitor_delivery_token_file.read_bytes()==before


def test_never_follows_unsafe_pending_file(sensor,tmp_path):
    (sensor.monitor_delivery_token_dir/pairing.PENDING).symlink_to(sensor.monitor_delivery_token_file)
    with pytest.raises(MonitorDeliveryError,match='Unsafe'):
        pairing._pair(sensor,'resume',Terminal('y\n'),Terminal())


def test_active_identity_recheck_prevents_wrong_sensor(sensor,monkeypatch):
    before=sensor.monitor_delivery_token_file.read_bytes()
    monkeypatch.setattr(pairing,'probe',lambda *args:dict(status='active',sensor='other'))
    with pytest.raises(MonitorDeliveryError,match='confirm activation'):
        pairing._pair(sensor,'generate',Terminal('pilot\ny\n'),Terminal())
    assert sensor.monitor_delivery_token_file.read_bytes()==before
    assert (sensor.monitor_delivery_token_dir/pairing.PENDING).exists()
