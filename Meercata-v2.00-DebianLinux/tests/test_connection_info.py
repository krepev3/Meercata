import io
import json
from pathlib import Path

import pytest

from meercata.cli import main
from meercata.connection_info import connection_info
from meercata.errors import MonitorDeliveryError
from meercata.paths import MeercataPaths


def config(tmp_path, endpoint='https://collector.example.test/api/honeypot/meercata/events'):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True)
    paths.controller_config_file.write_text('schema_version=1\n[monitor_delivery]\nendpoint=' + json.dumps(endpoint) + '\n')
    return paths


@pytest.mark.parametrize('endpoint,hostname,port,path', [
    ('https://secops.example.test/api/honeypot/meercata/events', 'secops.example.test', 443, '/api/honeypot/meercata/events'),
    ('https://collector.example.test:8443/v1/events', 'collector.example.test', 8443, '/v1/events'),
    ('https://[2001:db8::1]:9443/events', '2001:db8::1', 9443, '/events'),
])
def test_cli_reports_the_configured_host_port_and_path_without_accessing_queues(tmp_path, endpoint, hostname, port, path):
    paths = config(tmp_path, endpoint)
    output = io.StringIO()
    assert main(['alert-delivery', 'connection', '--json'], paths=paths, stdout=output) == 0
    value = json.loads(output.getvalue())
    assert (value['endpoint'], value['hostname'], value['port'], value['path']) == (endpoint, hostname, port, path)
    assert value['reachability'] == 'not-checked'
    assert value['authentication']['token'] == '[hidden]'
    assert not paths.state_dir.exists() and not paths.run_dir.exists()


def test_credentials_and_private_ca_are_references_only_not_read(tmp_path, monkeypatch):
    monkeypatch.setattr('meercata.connection_info._read_token', lambda *a, **k: pytest.fail('default view read a token'))
    paths = config(tmp_path)
    secret_file = paths.monitor_delivery_token_dir / 'secops.token'
    ca_file = paths.monitor_delivery_token_dir / 'private-ca.crt'
    paths.monitor_delivery_token_dir.mkdir()
    secret_file.write_text('NEVER-DISPLAY-THIS-TOKEN')
    with paths.controller_config_file.open('a') as f:
        f.write('token_file=' + json.dumps(str(secret_file)) + '\nca_file=' + json.dumps(str(ca_file)) + '\n')
    original = Path.open
    def protected(self, *args, **kwargs):
        if self in {secret_file, ca_file}: pytest.fail('credential material was accessed')
        return original(self, *args, **kwargs)
    monkeypatch.setattr(Path, 'open', protected)
    output = io.StringIO()
    assert main(['alert-delivery', 'connection'], paths=paths, stdout=output) == 0
    assert 'NEVER-DISPLAY' not in output.getvalue()
    assert 'API key: [hidden]' in output.getvalue()
    assert 'collector.example.test' in output.getvalue()
    assert connection_info(paths)['tls']['trust_store'] == 'private-ca'


def test_unconfigured_connection_does_not_create_state_or_fabricate_a_receiver(tmp_path):
    paths = MeercataPaths.isolated(tmp_path)
    paths.config_dir.mkdir(parents=True); paths.controller_config_file.write_text('schema_version=1\n')
    value = connection_info(paths)
    assert value['configured'] is False and value['hostname'] is None and value['endpoint'] is None
    assert not paths.state_dir.exists()


@pytest.mark.parametrize('endpoint', ['http://example.test/events', 'https://user:password@example.test/events',
                                    'https://example.test/events?token=SECRET', 'https://example.test:99999/events'])
def test_invalid_endpoints_are_refused_without_disclosing_embedded_secrets(tmp_path, endpoint):
    paths = config(tmp_path, endpoint); out, err = io.StringIO(), io.StringIO()
    assert main(['alert-delivery', 'connection', '--json'], paths=paths, stdout=out, stderr=err) != 0
    assert 'SECRET' not in err.getvalue() and 'password@' not in err.getvalue()


def test_plain_terminal_output_escapes_control_characters(tmp_path):
    paths = config(tmp_path, 'https://example.test/events\u001b[31m')
    output = io.StringIO()
    assert main(['alert-delivery', 'connection'], paths=paths, stdout=output) == 0
    assert '\x1b' not in output.getvalue() and '\\u001b' in output.getvalue()


def test_non_root_reveal_is_refused_before_any_configuration_or_credential_access(tmp_path, monkeypatch):
    monkeypatch.setattr('meercata.connection_info.os.geteuid', lambda: 1000)
    monkeypatch.setattr('meercata.connection_info._read_config', lambda *a: pytest.fail('non-root reveal read configuration'))
    output, errors = io.StringIO(), io.StringIO()
    code = main(['alert-delivery','connection','--show-token'],paths=MeercataPaths.isolated(tmp_path),stdout=output,stderr=errors)
    assert code != 0 and 'root terminal' in errors.getvalue()
    assert output.getvalue() == ''


@pytest.mark.parametrize('as_json',[False,True])
def test_explicit_root_reveal_shows_key_with_endpoint_and_creates_no_queue_state(tmp_path, monkeypatch, as_json):
    paths = config(tmp_path)
    paths.monitor_delivery_token_dir.mkdir()
    paths.monitor_delivery_token_file.write_text('test-API-token-display-fixture-12345\n')
    paths.monitor_delivery_token_file.chmod(0o640)
    monkeypatch.setattr('meercata.connection_info.os.geteuid', lambda: 0)
    output = io.StringIO()
    argv=['alert-delivery','connection','--show-token']+(['--json'] if as_json else [])
    assert main(argv,paths=paths,stdout=output) == 0
    value=output.getvalue()
    if as_json:
        parsed=json.loads(value)
        assert parsed['authentication']['token']=='test-API-token-display-fixture-12345'
        assert parsed['hostname']=='collector.example.test'
    else:
        assert 'API key: test-API-token-display-fixture-12345' in value
        assert 'API endpoint: https://collector.example.test/' in value
    assert not paths.state_dir.exists() and not paths.run_dir.exists()


def test_root_view_without_reveal_still_never_reads_the_key(tmp_path, monkeypatch):
    paths=config(tmp_path)
    monkeypatch.setattr('meercata.connection_info.os.geteuid',lambda:0)
    monkeypatch.setattr('meercata.connection_info._read_token',lambda *a,**k:pytest.fail('implicit root key read'))
    assert connection_info(paths)['authentication']['token']=='[hidden]'


def test_reveal_preserves_token_permission_and_format_checks_without_echoing_bad_values(tmp_path, monkeypatch):
    paths=config(tmp_path);paths.monitor_delivery_token_dir.mkdir()
    token=paths.monitor_delivery_token_file;token.write_text('invalid secret with spaces');token.chmod(0o640)
    monkeypatch.setattr('meercata.connection_info.os.geteuid',lambda:0)
    output,errors=io.StringIO(),io.StringIO()
    assert main(['alert-delivery','connection','--show-token'],paths=paths,stdout=output,stderr=errors) != 0
    assert 'invalid secret' not in output.getvalue()+errors.getvalue()
    token.write_text('test-API-token-display-fixture-12345');token.chmod(0o644)
    with pytest.raises(MonitorDeliveryError,match='permissions'):connection_info(paths,show_token=True)
