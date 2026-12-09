"""Exercise production file permissions in a disposable user-namespace chroot.

Run only through unshare --user --map-root-user. The staged package and marker
must already be inside the disposable root. No host service is controlled.
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

MARKER = "DISPOSABLE MEERCATA INTERFACE PERMISSION FIXTURE"


def main():
    mappings = [line.split() for line in Path("/proc/self/uid_map").read_text().splitlines()]
    assert os.geteuid() == 0 and len(mappings) == 1 and mappings[0][0] == "0" and mappings[0][2] == "1"
    root = Path(sys.argv[1]).resolve()
    assert root != Path("/") and root.is_dir() and root.stat().st_uid == 0
    assert (root / ".meercata-interface-fixture").read_text() == MARKER
    expected_refusal = sys.argv[2:] == ["--expect-revision2-refusal"]
    assert not sys.argv[2:] or expected_refusal

    sys.dont_write_bytecode = True
    sys.path.insert(0, str(root / "usr/lib/meercata/python"))
    import yaml
    import meercata.debian_lifecycle
    from meercata.errors import IdsOperationError, TransactionFailed
    from meercata.models import TransactionState
    from meercata.paths import MeercataPaths
    from meercata.privileged_interface import InterfaceConfiguration, _read

    os.umask(0o022)
    for relative, mode in (("etc/meercata", 0o755), ("etc/suricata", 0o755),
        ("var/lib/meercata", 0o1770), ("var/lib/meercata/privileged", 0o700),
        ("var/lib/meercata/privileged/ids", 0o700), ("var/log/meercata", 0o1770),
        ("var/log/meercata/privileged", 0o700), ("run/meercata", 0o1770),
        ("proc/sys/kernel/random", 0o755)):
        path = root / relative
        path.mkdir(parents=True, exist_ok=True)
        path.chmod(mode)
    toml = b'schema_version=1\n[health]\nmode="ids"\ninterface="eth0"\n'
    config = b'%YAML 1.1\n---\naf-packet:\n  - interface: eth0\n    threads: 2\n  - interface: default\n'
    (root / "etc/meercata/meercata.toml").write_bytes(toml)
    (root / "etc/meercata/meercata.toml").chmod(0o640)
    (root / "etc/suricata/suricata.yaml").write_bytes(config)
    (root / "etc/suricata/suricata.yaml").chmod(0o600)
    (root / "proc/sys/kernel/random/boot_id").write_text("c11aa010-1111-4111-8111-123456789abc\n")
    os.chroot(root)
    os.chdir("/")

    class Backend:
        def __init__(self):
            self.sequence, self.actions, self.bad_target = 0, [], None
            self.runtime = self.value(False)

        def value(self, active):
            self.sequence += 1
            return {"LoadState": "loaded", "ActiveState": "active" if active else "inactive",
                    "SubState": "running" if active else "dead", "Type": "notify",
                    "MainPID": str(100 + self.sequence) if active else "0",
                    "InvocationID": str(self.sequence), "ActiveEnterTimestampMonotonic": str(self.sequence * 10),
                    "InactiveEnterTimestampMonotonic": str(self.sequence * 10 + 1)}

        def show(self, unit):
            assert unit == "suricata.service"
            return dict(self.runtime)

        def check(self, unit, runtime):
            assert unit == "suricata.service"

        def validate(self, candidate, unit):
            assert yaml.safe_load(candidate.read_text())["af-packet"][0]["interface"]

        def change(self, action, unit):
            assert action in {"start", "stop"} and unit == "suricata.service"
            self.actions.append(action)
            self.runtime = self.value(action == "start")

        def verify(self, unit, interface):
            if interface == self.bad_target:
                raise IdsOperationError("simulated new-interface failure")
            actual = yaml.safe_load(Path("/etc/suricata/suricata.yaml").read_text())
            assert actual["af-packet"][0]["interface"] == interface
            return {"interface": interface, "capture_mode": "AF_PACKET_DEV"}

    backend = Backend()
    interface = lambda name: {"name": name, "ifindex": 2 if name == "eth0" else 3,
                               "state": "up", "kind": "ethernet"}
    service = InterfaceConfiguration(MeercataPaths.production(), backend=backend, interfaces=interface)
    assert service.production
    checks = []

    def apply(name):
        return service.apply(name, service.plan(name)["plan_sha256"])

    if expected_refusal:
        try:
            apply("eth0")
        except TransactionFailed as error:
            assert "configuration parents must be root-controlled" in str(error)
            record = service.ids._records()[0]
            assert record.state == TransactionState.ROLLED_BACK
            assert not backend.actions
            assert Path("/etc/meercata/meercata.toml").read_bytes() == toml
            assert Path("/etc/suricata/suricata.yaml").read_bytes() == config
            print(json.dumps({"status": "revision2-parent-refusal-reproduced",
                              "phase": record.errors[0]["phase"], "state": record.state.value,
                              "active_files_unchanged": True, "service_commands": backend.actions,
                              "ancestor_modes": {str(path): oct(path.stat().st_mode & 0o7777)
                                 for path in (Path("/var"), Path("/var/lib"), Path("/var/lib/meercata"))}}))
            return
        raise AssertionError("revision 2 must reproduce the reported refusal")

    assert apply("eth0")["state"] == "COMMITTED"
    assert not backend.actions
    assert Path("/etc/meercata/meercata.toml").read_bytes() == toml
    assert Path("/etc/suricata/suricata.yaml").read_bytes() == config
    checks.append("unchanged-selection-with-production-guards")
    assert apply("wlan0")["state"] == "COMMITTED"
    assert not backend.actions
    checks.append("stopped-switch-with-root-private-backups")
    backend.runtime = backend.value(True)
    assert apply("eth0")["state"] == "COMMITTED"
    assert backend.actions == ["stop", "start"]
    checks.append("running-switch-with-production-file-permissions")
    backend.bad_target = "wlan0"
    before = {path: path.read_bytes() for path in service.files.values()}
    try:
        apply("wlan0")
    except TransactionFailed as error:
        assert {path: path.read_bytes() for path in before} == before
        assert backend.actions == ["stop", "start", "stop", "start", "stop", "start"]
        assert service.ids.store.load(error.transaction_id).state == TransactionState.ROLLED_BACK
    else:
        raise AssertionError("failed verification must roll back")
    checks.append("owned-rollback-through-sticky-data-parent")

    protected = Path("/var/lib/meercata/privileged/ids/probe")
    protected.mkdir(mode=0o700)
    saved = protected / "candidate"
    saved.write_bytes(b"private bytes")
    saved.chmod(0o600)

    def refuses(path, **kwargs):
        try:
            _read(path, True, **kwargs)
        except IdsOperationError:
            return
        raise AssertionError("unsafe production path was accepted")

    _read(saved, True, private_store=True)
    refuses(saved)  # The exception is unavailable to ordinary configuration IO.
    for mode in (0o770, 0o1777):
        Path("/var/lib/meercata").chmod(mode)
        refuses(saved, private_store=True)
    Path("/var/lib/meercata").chmod(0o1770)
    protected.chmod(0o770)
    refuses(saved, private_store=True)
    protected.chmod(0o700)
    refuses(Path("/etc/meercata/meercata.toml"), private_store=True)
    Path("/etc/suricata").chmod(0o775)
    refuses(Path("/etc/suricata/suricata.yaml"))
    Path("/etc/suricata").chmod(0o755)
    checks.append("sticky-exception-is-scoped-and-other-permissions-stay-strict")
    print(json.dumps({"status": "production-interface-permissions-qualified", "checks": checks,
                      "production_guard_enabled": True, "uid": os.geteuid(),
                      "data_parent_mode": oct(Path("/var/lib/meercata").stat().st_mode & 0o7777),
                      "runtime_backend": "simulated; no host services", "transactions": len(service.ids._records())}))


if __name__ == "__main__":
    main()
