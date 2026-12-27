from __future__ import annotations

from datetime import datetime, timedelta, timezone
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from io import StringIO
from pathlib import Path
import shutil
import ssl
import subprocess
import threading

import pytest

from meercata import cli
from meercata import signed_update as update
import signed_repository_fixture as publisher

CURRENT = "2.0.0~dev30-1"
NEXT = "2.0.0~dev30-2"


class Terminal(StringIO):
    def isatty(self):
        return True


@pytest.fixture
def proposal(monkeypatch):
    calls = []
    row = {"Version": NEXT, "SHA256": "a" * 64}
    monkeypatch.setattr(update, "installed", lambda: CURRENT)
    monkeypatch.setattr(update, "check", lambda work: row)
    monkeypatch.setattr(update, "_download", lambda *args: calls.append("download") or Path("dummy"))
    monkeypatch.setattr(update, "_install", lambda *args: calls.append("install"))
    monkeypatch.setattr(update.os, "geteuid", lambda: 0)
    return calls, row


@pytest.mark.parametrize("version,reader,root,result,actions", [
    (CURRENT, Terminal("yes\n"), True, 0, []),
    ("2.0.0~dev29-5", Terminal("yes\n"), True, 3, []),
    (NEXT, Terminal("yes\n"), False, 0, []),
    (NEXT, StringIO("y\n"), True, 0, []),
    (NEXT, Terminal("\n"), True, 0, []),
    (NEXT, Terminal("no\n"), True, 0, []),
    (NEXT, Terminal("yes\n"), True, 0, ["download", "install"]),
])
def test_confirmation_and_version_policy(proposal, monkeypatch, version, reader, root, result, actions):
    calls, row = proposal
    row["Version"] = version
    monkeypatch.setattr(update.os, "geteuid", lambda: 0 if root else 1000)
    assert cli.main(["--update"], stdin=reader, stdout=Terminal(), stderr=StringIO()) == result
    assert calls == actions


def test_update_exclusive_and_exact(proposal):
    assert cli.main(["--update", "ids", "stop"]) == 2
    assert cli.main(["--update", "--update"]) == 2
    with pytest.raises(SystemExit):
        cli.main(["--up"])
    assert proposal[0] == []


def test_bootstrap_hash_mismatch(proposal):
    assert update.run_update(Terminal("y\n"), Terminal(), StringIO(), expected_digest="b" * 64) == 3
    assert proposal[0] == []


def test_missing_or_untrusted_key_stops_before_network(tmp_path, monkeypatch):
    monkeypatch.setattr(update, "KEY", tmp_path / "archive.gpg")
    with pytest.raises(update.UpdateError, match="not configured"):
        update._trust_anchor()
    update.KEY.write_bytes(b"invalid")
    update.KEY.chmod(0o666)
    with pytest.raises(update.UpdateError, match="Unsafe"):
        update._trust_anchor()


@pytest.fixture
def machine(tmp_path, monkeypatch):
    lock = tmp_path / "lock"
    lock.touch()
    monkeypatch.setattr(update, "LOCK", lock)
    original = update.os.fstat
    from types import SimpleNamespace
    def stat(fd):
        st = original(fd)
        return SimpleNamespace(st_uid=0, st_mode=st.st_mode) if st.st_ino == lock.stat().st_ino else st
    monkeypatch.setattr(update.os, "fstat", stat)
    mkdtemp = update.tempfile.mkdtemp
    monkeypatch.setattr(update.tempfile, "mkdtemp", lambda **kw: mkdtemp(dir=tmp_path))
    active = {"meercata-ids-network-recovery.timer", "meercata-alert-delivery.timer"}
    state = {"installed": CURRENT, "fail": "", "calls": [], "active": active}
    monkeypatch.setattr(update, "installed", lambda: state["installed"])

    def unit(name):
        return {"ActiveState": "active" if name in active else "inactive",
                "UnitFileState": "enabled", "LoadState": "loaded"}
    monkeypatch.setattr(update, "_unit", unit)

    def run(*args, **kwargs):
        state["calls"].append(args)
        if args[1] == "stop":
            active.remove(args[2])
            if state["fail"] == "stop":
                raise update.UpdateError("stop error")
        if args[1] == "start":
            active.add(args[2])
        if "--install" in args:
            assert not active
            if state["fail"] == "dpkg":
                raise update.UpdateError("install error")
            state["installed"] = NEXT
    monkeypatch.setattr(update, "_run", run)
    return state


@pytest.mark.parametrize("failure", ["", "stop", "dpkg"])
def test_locked_install_preserves_previous_timers(machine, failure):
    active = machine["active"].copy()
    machine["fail"] = failure
    if failure:
        with pytest.raises(update.UpdateError, match="Timers paused" if failure == "dpkg" else "stop error"):
            update._install(Path("dummy"), CURRENT, NEXT)
    else:
        update._install(Path("dummy"), CURRENT, NEXT)
        assert machine["installed"] == NEXT
    assert machine["active"] == (set() if failure == "dpkg" else active)
    assert not any("suricata.service" in args or "secops-portal.service" in args for args in machine["calls"])


class Quiet(SimpleHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass


@pytest.mark.skipif(not all(shutil.which(tool) for tool in (
    "gpg", "gpgconf", "sqv", "apt-get", "apt-ftparchive", "dpkg-deb", "openssl")),
    reason="Debian repository tools required")
def test_signed_https_repository(tmp_path, monkeypatch):
    if update.os.geteuid() == 0:
        pytest.skip("Run the isolated HTTPS test unprivileged")
    base = tmp_path
    home = base / "signer"
    home.mkdir(mode=0o700)
    repo = base / "served"
    deb = base / "pkg"
    (deb / "DEBIAN").mkdir(parents=True)
    control = ("Package: meercata\nArchitecture: all\nVersion: " + NEXT
               + "\nMaintainer: Test <test@example.test>\nDescription: fixture\n")
    (deb / "DEBIAN/control").write_text(control)
    artifact = base / "test.deb"
    publisher.run("/usr/bin/dpkg-deb", "--build", str(deb), str(artifact))
    status = base / "status"
    status.write_text("Status: install ok installed\n" + control.replace(NEXT, CURRENT) + "\n")
    cert = base / "server.crt"
    key = base / "server.key"
    publisher.run("/usr/bin/openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                  "-days", "1", "-subj", "/CN=localhost", "-addext", "subjectAltName=IP:127.0.0.1",
                  "-keyout", str(key), "-out", str(cert))
    server = ThreadingHTTPServer(("127.0.0.1", 0), partial(Quiet, directory=str(repo)))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    server.socket = ctx.wrap_socket(server.socket, server_side=True)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(update, "CHANNEL", f"https://127.0.0.1:{server.server_port}/")
    monkeypatch.setattr(update, "KEY", base / "archive.gpg")
    monkeypatch.setattr(update, "_trust_anchor", lambda: None)
    original = update._apt_config

    def config(work):
        path = original(work)
        with path.open("a") as stream:
            stream.write(f'Acquire::https::CaInfo "{cert}";\nDir::State::status "{status}";\n')
        return path

    monkeypatch.setattr(update, "_apt_config", config)

    def work(name):
        dest = base / name
        dest.mkdir()
        return dest

    try:
        secret = b"disposable test key\n"
        fp, public = publisher.signing_key(home, secret, create=True)
        assert publisher.signing_key(home, secret, create=False) == (fp, public)
        update.KEY.write_bytes(public)
        data = artifact.read_bytes()
        stage = work("stage")
        publisher.stage(stage, data, NEXT, home, fp, public, secret)
        publisher.publish(stage, repo)
        assert not (repo / "archive.gpg").exists()
        assert not (repo / "private-keys-v1.d").exists()
        current = work("trusted")
        row = update.check(current)
        assert row["Version"] == NEXT
        assert update._download(current, row).read_bytes() == data
        other = Path("/usr/share/keyrings/debian-archive-keyring.gpg")
        update.KEY.write_bytes(other.read_bytes() if other.exists() else b"wrong key")
        with pytest.raises(update.UpdateError):
            update.check(work("wrong"))
        update.KEY.write_bytes(public)
        signed = repo / publisher.SUITE / "InRelease"
        good = signed.read_bytes()
        signed.write_bytes(good.replace(b"Origin: Meercata", b"Origin: Other"))
        with pytest.raises(update.UpdateError):
            update.check(work("tampered"))
        signed.write_bytes(good)
        path = repo / row["Filename"]
        path.write_bytes(b"x" * len(data))
        damaged = work("damaged")
        with pytest.raises(update.UpdateError):
            update._download(damaged, update.check(damaged))
        path.write_bytes(data)
        expired = work("expired")
        publisher.stage(expired, data, NEXT, home, fp, public, secret,
                        now=datetime.now(timezone.utc) - timedelta(days=32))
        publisher.publish(expired, repo)
        with pytest.raises(update.UpdateError):
            update.check(work("stale"))
    finally:
        server.shutdown()
        server.server_close()
        thread.join()
        subprocess.run(["/usr/bin/gpgconf", "--homedir", str(home), "--kill", "gpg-agent"])
        shutil.rmtree(home)
        key.unlink()
