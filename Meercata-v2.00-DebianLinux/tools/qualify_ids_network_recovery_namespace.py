"""Qualify recovery with a private Suricata child in disposable namespaces.

No host service, interface, firewall or installed configuration is changed.
The production systemd adapter still needs a disposable installed-system gate.
"""
from __future__ import annotations

import argparse
from dataclasses import replace
import hashlib
import http.server
import json
import os
from pathlib import Path
import secrets
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from types import SimpleNamespace
import uuid

SOURCE = Path(__file__).resolve().parents[1]
INTERFACE, PEER = "mrcap0", "mrpeer0"
SID = 9900029
MARKER = "DISPOSABLE MEERCATA NETWORK RECOVERY FIXTURE"


def run(argv, timeout=15):
    result = subprocess.run(argv, check=True, capture_output=True, text=True, timeout=timeout)
    return result.stdout


def wait_for(predicate, seconds=20):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        value = predicate()
        if value:
            return value
        time.sleep(0.2)
    raise RuntimeError("private qualification deadline expired")


def host_sensor():
    return run(["/usr/bin/systemctl", "show", "suricata.service", "--no-pager",
                "--property=ActiveState,SubState,MainPID,InvocationID,NRestarts"])


SERVER = """
import http.server, subprocess, time
deadline=time.monotonic()+15
while time.monotonic()<deadline:
    if subprocess.run(['/usr/sbin/ip','link','show','mrpeer0'],stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL).returncode==0:
        break
    time.sleep(.1)
else:
    raise RuntimeError('peer did not arrive')
for command in (
    ['/usr/sbin/ip','addr','add','198.18.29.2/30','dev','mrpeer0'],
    ['/usr/sbin/ip','link','set','mrpeer0','up'],
    ['/usr/sbin/ip','link','set','lo','up'],
):
    subprocess.run(command,check=True)
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Length','2')
        self.end_headers()
        self.wfile.write(b'ok')
    def log_message(self,*args):pass
http.server.HTTPServer(('198.18.29.2',8080),Handler).serve_forever()
"""


def inside(work):
    mappings = [line.split() for line in Path("/proc/self/uid_map").read_text().splitlines()]
    if (os.geteuid() != 0 or len(mappings) != 1
            or mappings[0][0] != "0" or mappings[0][2] != "1"):
        raise RuntimeError("private mapped-user namespace required")
    marker = json.loads((work / "marker.json").read_text())
    if (marker["marker"] != MARKER or os.stat("/proc/self/ns/net").st_ino == marker["host_net_inode"]
            or os.getpid() != 1):
        raise RuntimeError("private network/PID namespace required")
    interfaces = json.loads(run(["/usr/sbin/ip", "-j", "link", "show"]))
    if [row["ifname"] for row in interfaces] != ["lo"]:
        raise RuntimeError("refusing a network namespace that already has interfaces")
    sys.dont_write_bytecode = True
    sys.path.insert(0, str(work / "stage/usr/lib/meercata/python"))
    from meercata import __version__
    from meercata.health import HealthCollector, HealthService
    from meercata.health_config import load_health_config
    from meercata.ids_network_recovery import Link, NetworkRecovery, RecoveryLimits
    from meercata.paths import MeercataPaths
    from meercata.suricata_socket import SuricataSocketClient

    paths = MeercataPaths.isolated(work / "fixture")
    for path in (paths.config_dir, paths.suricata_config_dir, paths.suricata_rules_dir,
                 paths.suricata_log_dir, paths.suricata_run_dir):
        path.mkdir(parents=True, exist_ok=True)
    sys_root = work / "private-sys"
    sys_root.mkdir()
    run(["/usr/bin/mount", "-t", "sysfs", "-o", "ro,nosuid,nodev,noexec", "sysfs", str(sys_root)])
    socket = paths.suricata_run_dir / "suricata-command.socket"
    paths.controller_config_file.write_text(
        f'schema_version=1\n[health]\nmode="ids"\ninterface="{INTERFACE}"\n'
        'socket_timeout_seconds=1\n')
    (paths.config_dir / "ids-network-recovery.toml").write_text("schema_version=1\nenabled=true\n")
    rules = paths.suricata_rules_dir / "suricata.rules"
    rules.write_text(
        'alert http any any -> any any (msg:"Meercata isolated recovery canary"; '
        'flow:established,to_server; http.user_agent; content:"Meercata-recovery-test"; '
        f'priority:1; sid:{SID}; rev:1;)\n')
    paths.suricata_config_file.write_text(
        "%YAML 1.1\n---\nrunmode: workers\n"
        f"default-log-dir: {paths.suricata_log_dir}\n"
        f"default-rule-path: {paths.suricata_rules_dir}\nrule-files: [suricata.rules]\n"
        "stats:\n  enabled: yes\n  interval: 1\n"
        "stream:\n  checksum-validation: no\n"
        "af-packet:\n"
        f"  - interface: {INTERFACE}\n"
        "    threads: 1\n    cluster-id: 29\n    cluster-type: cluster_flow\n"
        "    use-mmap: yes\n    tpacket-v3: yes\n"
        "outputs:\n  - eve-log:\n      enabled: yes\n      filetype: regular\n"
        "      filename: eve.json\n      types:\n        - alert\n        - stats:\n"
        "            totals: yes\n            threads: no\n"
        f"unix-command:\n  enabled: yes\n  filename: {socket}\n"
        "logging:\n  default-log-level: info\n  outputs:\n"
        f"    - file:\n        enabled: yes\n        filename: {work / 'suricata.log'}\n"
    )
    server = heartbeat = None
    sensor = None
    checks = []

    class NativeSensor:
        def __init__(self):
            self.process = None
            self.started = 0
            self.invocation = ""
            self.restarts = 0
            self.inject = False
            self.inject_packets = 100000
            self.inject_drops = 0
            self.stdout = (work / "sensor.stdout").open("wb")
            self.health_service = HealthService(HealthCollector(
                load_health_config(paths), paths, commands=self, sys_root=sys_root))

        def start(self):
            self.started = time.clock_gettime(time.CLOCK_BOOTTIME)
            self.invocation = uuid.uuid4().hex
            self.process = subprocess.Popen([
                "/usr/bin/suricata", "-c", str(paths.suricata_config_file),
                f"--af-packet={INTERFACE}", "--pidfile", str(paths.suricata_run_dir / "suricata.pid"),
                "--init-errors-fatal",
            ], stdout=self.stdout, stderr=self.stdout)
            def ready():
                if self.process.poll() is not None:
                    raise RuntimeError("private sensor startup failed; inspect sensor.stdout")
                if not socket.exists():
                    return False
                try:
                    with SuricataSocketClient(socket, 1) as client:
                        return isinstance(client.request("dump-counters"), dict)
                except Exception:
                    return False
            wait_for(ready)

        def stop(self):
            if self.process is not None and self.process.poll() is None:
                self.process.terminate()
                try:
                    self.process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self.process.kill()
                    self.process.wait(timeout=5)

        def runtime(self):
            active = self.process is not None and self.process.poll() is None
            return {"ActiveState": "active" if active else "inactive",
                    "SubState": "running" if active else "dead", "LoadState": "loaded",
                    "MainPID": str(self.process.pid) if active else "0",
                    "InvocationID": self.invocation, "Type": "notify", "Result": "success",
                    "ExecMainStatus": "0", "ActiveEnterTimestampMonotonic": str(int(self.started * 1e6)),
                    "InactiveEnterTimestampMonotonic": "0", "started_boot_seconds": self.started}

        def run(self, command_id):
            if command_id != "systemd.suricata.show":
                raise RuntimeError("host service command refused in private fixture")
            return SimpleNamespace(
                succeeded=True, stdout_truncated=False, stderr_truncated=False,
                stdout="".join(f"{key}={value}\n" for key, value in self.runtime().items()),
                stderr="", return_code=0, timed_out=False)

        def link(self, _interface):
            base = sys_root / "class/net" / INTERFACE
            return Link((base / "operstate").read_text().strip() == "up"
                        and (base / "carrier").read_text().strip() == "1",
                        int((base / "ifindex").read_text()), int((base / "carrier_changes").read_text()))

        def health(self):
            report = self.health_service.collect().to_dict()
            if self.inject:
                self.inject_packets += 100
                self.inject_drops += 20
                row = next(row for row in report["checks"] if row["id"] == "packet_loss")
                row.update(status="critical", observed={
                    "source": "iface-stat", "packets": self.inject_packets, "drops": self.inject_drops})
                report.update(status="critical", exit_code=2)
            return report

        def verify_target(self, current, _config):
            if (self.process is None or current["MainPID"] != str(self.process.pid)
                    or os.stat(f"/proc/{self.process.pid}/ns/net").st_ino
                    != os.stat("/proc/self/ns/net").st_ino):
                raise RuntimeError("fixture may restart only its own private sensor")

        def try_restart(self):
            self.stop()
            self.inject = False
            self.start()
            self.restarts += 1

    def canary():
        eve = paths.suricata_log_dir / "eve.json"
        with eve.open("rb") as stream:
            stream.seek(0, os.SEEK_END)
            port = int(run([
                "/usr/bin/curl", "--silent", "--show-error", "--noproxy", "*", "--ipv4",
                "--interface", INTERFACE, "--connect-timeout", "2", "--max-time", "3",
                "-A", "Meercata-recovery-test/" + secrets.token_hex(8),
                "-o", "/dev/null", "-w", "%{local_port}", "http://198.18.29.2:8080/",
            ], timeout=5))
            def alert():
                position = stream.tell()
                for line in stream:
                    if not line.endswith(b"\n"):
                        stream.seek(position)
                        return None
                    position = stream.tell()
                    row = json.loads(line)
                    if (row.get("event_type") == "alert" and row.get("src_port") == port
                            and row.get("alert", {}).get("signature_id") == SID):
                        return hashlib.sha256(line).hexdigest()
                return None
            return wait_for(alert, 10)

    try:
        server = subprocess.Popen(["/usr/bin/unshare", "--net", "/usr/bin/python3", "-c", SERVER],
                                  stdout=subprocess.DEVNULL, stderr=(work / "server.stderr").open("wb"))
        wait_for(lambda: os.stat(f"/proc/{server.pid}/ns/net").st_ino
                 != os.stat("/proc/self/ns/net").st_ino)
        run(["/usr/sbin/ip", "link", "add", INTERFACE, "type", "veth", "peer", "name", PEER])
        run(["/usr/sbin/ip", "link", "set", PEER, "netns", str(server.pid)])
        run(["/usr/sbin/ip", "addr", "add", "198.18.29.1/30", "dev", INTERFACE])
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "up"])
        run(["/usr/sbin/ip", "link", "set", "lo", "up"])
        wait_for(lambda: subprocess.run(
            ["/usr/bin/ping", "-n", "-c", "1", "-W", "1", "198.18.29.2"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL).returncode == 0)
        heartbeat = subprocess.Popen([
            "/usr/bin/ping", "-n", "-i", ".2", "-c", "600", "-w", "120", "198.18.29.2",
        ], stdout=subprocess.DEVNULL, stderr=(work / "heartbeat.stderr").open("wb"))
        sensor = NativeSensor()
        sensor.start()
        wait_for(lambda: sensor.health()["status"] == "healthy")
        before_canary = canary()
        checks.append("native-af-packet-and-initial-real-canary")
        limits = replace(RecoveryLimits(), stable_seconds=2, startup_grace_seconds=2,
                         minimum_sample_seconds=1, verification_seconds=25)
        guard = NetworkRecovery(paths, backend=sensor, limits=limits)
        guard.check()
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "down"])
        assert guard.check()["status"] == "waiting-for-link"
        checks.append("actual-interface-down-does-not-restart")
        run(["/usr/sbin/ip", "link", "set", INTERFACE, "up"])
        assert guard.check()["status"] == "settling"
        # Inject only the loss counters. The engine, socket, process, interface,
        # EVE, locking, receipt IO, restart and subsequent health remain real.
        sensor.inject = True
        result = None
        for _ in range(12):
            time.sleep(1)
            result = guard.check()
            if result["status"] == "recovered":
                break
        if result["status"] != "recovered" or sensor.restarts != 1:
            raise RuntimeError(f"private recovery did not complete: {result}")
        checks.append("fault-injected-persistent-loss-restarts-only-private-child")
        after_canary = canary()
        assert before_canary != after_canary
        checks.append("new-sensor-real-health-progress-and-canary")
        time.sleep(1)
        assert guard.check()["status"] == "observing" and sensor.restarts == 1
        checks.append("no-repeat-restart-after-verified-recovery")
        return {"schema_version": 1, "status": "ids-network-recovery-namespace-qualified",
                "project_version": __version__, "checks": checks, "recovery": result,
                "initial_canary_eve_sha256": before_canary,
                "post_restart_canary_eve_sha256": after_canary,
                "private_sensor_restarts": sensor.restarts,
                "interface": INTERFACE, "signature_id": SID,
                "limitations": [
                    "Private veth/PID/user namespaces; no laptop Wi-Fi interruption.",
                    "Persistent loss counters are injected; the engine/driver failure is not reproduced.",
                    "The sensor is an owned child adapter, not a real systemd service.",
                    "Startup/link grace periods are shortened for this bounded integration gate.",
                    "Installed root adapter, systemd sandbox and real Wi-Fi recovery remain separate gates.",
                ]}
    finally:
        if sensor:
            sensor.stop()
            sensor.stdout.close()
        for process in (heartbeat, server):
            if process is not None and process.poll() is None:
                process.terminate()
                try:
                    process.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=5)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inside", type=Path, help=argparse.SUPPRESS)
    args = parser.parse_args()
    if args.inside:
        print(json.dumps(inside(args.inside.resolve()), sort_keys=True))
        return
    sys.path.insert(0, str(SOURCE))
    from meercata.command_runner import CommandDefinition, CommandRunner
    from meercata.package_builder import ProductionPackageBuilder
    work = Path(tempfile.mkdtemp(prefix="meercata-network-recovery-", dir="/var/tmp"))
    print(f"Qualification output: {work}", flush=True)
    before = host_sensor()
    (work / "marker.json").write_text(json.dumps({
        "marker": MARKER, "host_net_inode": os.stat("/proc/self/ns/net").st_ino}))
    manifest = ProductionPackageBuilder(SOURCE, work / "stage").stage()
    command = CommandDefinition.fixed((
        "/usr/bin/unshare", "--user", "--map-root-user", "--net", "--mount", "--pid",
        "--fork", "--mount-proc", "/usr/bin/python3", str(Path(__file__).resolve()),
        "--inside", str(work)), timeout_seconds=240)
    result = CommandRunner({"namespace.recovery": command}).run("namespace.recovery")
    (work / "inside.stdout").write_text(result.stdout)
    (work / "inside.stderr").write_text(result.stderr)
    unchanged = host_sensor() == before
    if not result.succeeded or result.stdout_truncated or result.stderr_truncated:
        report = {"schema_version": 1, "status": "failed", "host_sensor_unchanged": unchanged,
                  "error": result.stderr[-3000:], "output_directory": str(work)}
    else:
        report = json.loads(result.stdout.splitlines()[-1])
        report.update(host_sensor_unchanged=unchanged, output_directory=str(work),
                      candidate_manifest_version=manifest["version"],
                      qualifier_source_sha256=hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
                      guard_source_sha256=hashlib.sha256(
                          (SOURCE / "meercata/ids_network_recovery.py").read_bytes()).hexdigest())
        if not unchanged:
            report.update(status="failed", error="host sensor identity/state changed during the isolated gate")
    (work / "report.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps(report, indent=2, sort_keys=True))
    if report["status"] != "ids-network-recovery-namespace-qualified":
        raise SystemExit(1)


if __name__ == "__main__":
    main()
