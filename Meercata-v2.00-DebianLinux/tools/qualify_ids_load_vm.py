"""Bounded full-ET/Open IDS replay and alert-pressure profiling in a guest VM."""
from __future__ import annotations

import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import pwd
import re
import signal
import socket
import subprocess
import sys
import time

try:
    from tools import ids_load_profile as packets
    from tools import qualify_ids_alert_delivery_vm as support
    from tools.qualify_ids_alerts_vm import guard as platform_guard, CONFIRMATION as PLATFORM_CONFIRMATION
except ModuleNotFoundError:
    import ids_load_profile as packets
    import qualify_ids_alert_delivery_vm as support
    from qualify_ids_alerts_vm import guard as platform_guard, CONFIRMATION as PLATFORM_CONFIRMATION

CONFIRMATION = "QUALIFY DISPOSABLE MEERCATA DEBIAN 13 FULL RULESET IDS LOAD VM"
PACKAGE_SHA256 = "dd1fedcbbb4958be3ae76f5fc6b6478e51d6484f6de588646ab2d2975a897816"
WORK = Path("/root/meercata-ids-load-dev27")
SOURCE = Path("/root/ids-load-source")
CORPUS = Path("/usr/lib/meercata/regression-packs/production-baseline-v1")
CONFIG = Path("/etc/meercata/meercata.toml")
RULES = Path("/var/lib/suricata/rules/suricata.rules")
EVE = Path("/var/log/suricata/eve.json")
NAMESPACE, SENSOR_INTERFACE, TX_INTERFACE = "mrc-load-tx", "mrc-ids0", "mrc-tx0"
SENSOR = "meercata-suricata-ids.service"
TOKEN = Path("/etc/meercata/credentials/ids-load-token")
CA = Path("/etc/meercata/credentials/ids-load-ca.pem")
USER = ["/usr/bin/setpriv", "--reuid=meercata", "--regid=meercata", "--init-groups"]
CLI = [*USER, "/usr/bin/meercata", "alert-delivery"]
PROFILES = (("100pps", 100, 1), ("1000pps", 1000, 10), ("5000pps", 5000, 50),
            ("20000pps", 20000, 200), ("50000pps", 50000, 500))
MAX_EVE_BYTES = 512 * 1024 * 1024
MAX_RSS_BYTES = 1536 * 1024 * 1024


def run(argv, code=0, timeout=120):
    return support.run(argv, code=code, timeout=timeout)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def check_hash(value):
    if not isinstance(value, str) or re.fullmatch(r"[0-9a-f]{64}", value) is None:
        raise ValueError("rules digest must be canonical SHA-256")


def verify_rules(expected):
    check_hash(expected)
    base = SOURCE / "rules/suricata.rules"
    if digest(base) != expected:
        raise ValueError("full ET/Open snapshot differs from the approved digest")
    support.installed_imports()
    from meercata.rule_parser import summarize_ruleset
    summary = summarize_ruleset(base.read_bytes())
    assert summary.active_rules >= 40000, summary.active_rules
    identities = {signature.key for signature in summary.signatures if signature.enabled}
    assert {(1, sid) for sid in packets.ORACLE_SIDS[:-1]} <= identities
    assert (1, packets.CANARY_SID) not in identities
    active = summarize_ruleset(RULES.read_bytes())
    assert active.active_rules == summary.active_rules + 1
    assert {(1, sid) for sid in packets.ORACLE_SIDS} <= {s.key for s in active.signatures if s.enabled}
    snapshot = json.loads((SOURCE / "snapshot.json").read_text())
    assert snapshot["base_rules"]["sha256"] == expected and snapshot["active_sha256"] == digest(RULES)
    return {**snapshot, "active_rules_with_canary": active.active_rules}


def configure_topology():
    assert Path("/proc/sys/net/ipv4/ip_forward").read_text().strip() == "0"
    assert not Path("/sys/class/net" + "/" + SENSOR_INTERFACE).exists()
    assert NAMESPACE not in run(["/usr/sbin/ip", "netns", "list"])
    run(["/usr/sbin/ip", "netns", "add", NAMESPACE])
    try:
        run(["/usr/sbin/ip", "link", "add", SENSOR_INTERFACE, "type", "veth", "peer", "name", TX_INTERFACE])
        run(["/usr/sbin/ip", "link", "set", TX_INTERFACE, "netns", NAMESPACE])
        run(["/usr/sbin/sysctl", "-w", f"net.ipv6.conf.{SENSOR_INTERFACE}.disable_ipv6=1"])
        run(["/usr/sbin/ip", "netns", "exec", NAMESPACE, "/usr/sbin/sysctl", "-w", f"net.ipv6.conf.{TX_INTERFACE}.disable_ipv6=1"])
        for prefix, interface, mac in (([], SENSOR_INTERFACE, "02:00:00:00:00:02"),
                                        (["netns", "exec", NAMESPACE, "/usr/sbin/ip"], TX_INTERFACE, "02:00:00:00:00:01")):
            command = ["/usr/sbin/ip", *prefix, "link", "set", interface, "address", mac, "arp", "off", "up"]
            run(command)
        run(["/usr/sbin/ethtool", "-K", SENSOR_INTERFACE, "gro", "off", "gso", "off", "tso", "off", "tx", "off", "rx", "off"])
        run(["/usr/sbin/ip", "netns", "exec", NAMESPACE, "/usr/sbin/ethtool", "-K", TX_INTERFACE,
             "gro", "off", "gso", "off", "tso", "off", "tx", "off", "rx", "off"])
        interfaces = json.loads(run(["/usr/sbin/ip", "-j", "address", "show", SENSOR_INTERFACE]))
        assert not interfaces[0]["addr_info"]
        assert json.loads(run(["/usr/sbin/ip", "-n", NAMESPACE, "-j", "route", "show"])) == []
        return {"sensor_interface": SENSOR_INTERFACE, "replay_interface": TX_INTERFACE,
                "replay_namespace": NAMESPACE, "sensor_addresses": [], "namespace_routes": [],
                "ipv4_forwarding": False, "offloads_disabled": True,
                "capture_workers": 2, "management_interface_used_for_replay": False}
    except BaseException:
        cleanup_topology()
        raise


def cleanup_topology():
    subprocess.run(["/usr/sbin/ip", "netns", "delete", NAMESPACE], capture_output=True)
    subprocess.run(["/usr/sbin/ip", "link", "delete", SENSOR_INTERFACE], capture_output=True)


def iter_eve(start=0, end=None):
    if not EVE.exists():
        return
    size = EVE.stat().st_size
    assert size <= MAX_EVE_BYTES, "qualification EVE size ceiling exceeded"
    end = size if end is None else min(end, size)
    with EVE.open("rb") as source:
        source.seek(start)
        while source.tell() < end:
            line = source.readline(min(2 * 1024 * 1024 + 1, end - source.tell()))
            if not line.endswith(b"\n"):
                break
            assert len(line) <= 2 * 1024 * 1024
            event = json.loads(line)
            yield source.tell(), event


def flatten(value, prefix=""):
    result = {}
    for key, item in value.items():
        name = prefix + key
        if isinstance(item, dict):
            result.update(flatten(item, name + "."))
        elif type(item) is int and item >= 0:
            result[name] = item
    return result


def latest_stats(start=0):
    current = None
    # Bound the tail read, while keeping a complete line boundary.
    actual = max(start, max(0, EVE.stat().st_size - 2 * 1024 * 1024))
    if actual > start:
        with EVE.open("rb") as source:
            source.seek(actual);source.readline();actual = source.tell()
    for offset, event in iter_eve(actual):
        if event.get("event_type") == "stats":
            current = {"offset": offset, "timestamp": event["timestamp"], "counters": flatten(event["stats"])}
    return current


def quiet_stats(start):
    started = time.monotonic()
    previous, stable, deadline = None, 0, started + 15
    while time.monotonic() < deadline:
        current = latest_stats(start)
        if current is not None and (previous is None or current["timestamp"] != previous["timestamp"]):
            if previous is not None and current["counters"]["decoder.pkts"] == previous["counters"]["decoder.pkts"]:
                stable += 1
            else:
                stable = 0
            previous = current
            # EVE may emit once per second while worker-local counters sync
            # less frequently. A short repeated plateau is not a final total.
            if stable >= 4 and time.monotonic() - started >= 5:
                return current
        time.sleep(.2)
    raise RuntimeError("sensor counters did not become quiescent")


WARMUP = '''import socket,sys,time
frame=bytes.fromhex(sys.argv[1])
with socket.socket(socket.AF_PACKET,socket.SOCK_RAW) as sender:
 sender.bind(("mrc-tx0",0))
 while True:
  sender.send(frame);time.sleep(.05)
'''


def start_sensor():
    offset = EVE.stat().st_size if EVE.exists() else 0
    warm = packets.canary_frame(packets.client_address(0), 0, tag=b"MRCSTART8")
    process = subprocess.Popen(["/usr/sbin/ip", "netns", "exec", NAMESPACE, "/usr/bin/python3", "-c", WARMUP, warm.hex()],
                               stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    try:
        value = json.loads(run(["/usr/bin/meercata", "ids", "start", "--json"], timeout=240))
        assert value["state"] == "COMMITTED" and value["artefacts"]["verified"]["health"]["status"] == "healthy"
    finally:
        process.terminate();process.wait(timeout=10)
    assert support.service(SENSOR)["ActiveState"] == "active"
    responses = {}
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
        client.settimeout(5);client.connect("/run/suricata/suricata-command.socket")
        reader = client.makefile("rb")
        for request in ({"version": "0.2"}, {"command": "ruleset-stats"}, {"command": "ruleset-failed-rules"}):
            client.sendall((json.dumps(request) + "\n").encode())
            response = json.loads(reader.readline(65536))
            assert response.get("return") == "OK", response
            responses[request.get("command", "handshake")] = response.get("message")
    expected_rules = json.loads((SOURCE / "snapshot.json").read_text())["base_rules"]["active_rules"] + 1
    loaded = sum(row["rules_loaded"] for row in responses["ruleset-stats"])
    assert loaded == expected_rules and responses["ruleset-failed-rules"] == []
    assert all(row.get("rules_failed", 0) == row.get("rules_skipped", 0) == 0 for row in responses["ruleset-stats"])
    health = {**value["artefacts"]["verified"]["health"], "runtime_rules_loaded": loaded,
              "runtime_rules_failed": 0, "runtime_rules_skipped": 0}
    return offset, quiet_stats(offset), health


def stop_sensor():
    value = json.loads(run(["/usr/bin/meercata", "ids", "stop", "--json"], timeout=150))
    assert value["state"] == "COMMITTED" and support.service(SENSOR)["MainPID"] == "0"


def parse_replay(text):
    match = re.search(r"Actual:\s+(\d+) packets \((\d+) bytes\) sent in ([0-9.]+) seconds", text)
    if match is None:
        raise ValueError("tcpreplay did not report actual packets/bytes/duration")
    count, size, duration = int(match[1]), int(match[2]), float(match[3])
    if count <= 0 or duration <= 0:
        raise ValueError("tcpreplay measurement is empty")
    failed = re.search(r"Failed packets:\s*(\d+)", text)
    if failed is None or int(failed[1]) != 0:
        raise ValueError("tcpreplay reported injection failure")
    return {"sent_packets": count, "sent_l2_bytes": size, "transmit_seconds": duration,
            "achieved_pps": round(count / duration, 3), "achieved_l2_mbps": round(size * 8 / duration / 1e6, 6)}


def process_sample(pid):
    fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    rss = next(int(line.split()[1]) * 1024 for line in Path(f"/proc/{pid}/status").read_text().splitlines() if line.startswith("VmRSS:"))
    available = next(int(line.split()[1]) * 1024 for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemAvailable:"))
    return {"monotonic": time.monotonic(), "cpu_ticks": int(fields[11]) + int(fields[12]),
            "rss_bytes": rss, "memory_available_bytes": available}


def replay(path, requested_pps, pid):
    assert requested_pps in {100, 1000, 5000, 20000, 50000}
    argv = ["/usr/sbin/ip", "netns", "exec", NAMESPACE, "/usr/bin/tcpreplay", "--no-load-opts",
            "--preload-pcap", "--no-flow-stats", "--intf1=" + TX_INTERFACE, "--pps=" + str(requested_pps), str(path)]
    samples = [process_sample(pid)]
    started = time.monotonic()
    with (WORK / (path.stem + ".replay.log")).open("wb") as output:
        process = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.STDOUT)
        try:
            while process.poll() is None:
                assert time.monotonic() - started < 45, "bounded replay timed out"
                samples.append(process_sample(pid));time.sleep(.2)
            assert process.returncode == 0
        finally:
            if process.poll() is None:
                process.kill();process.wait()
    samples.append(process_sample(pid))
    actual = parse_replay((WORK / (path.stem + ".replay.log")).read_text())
    hz = os.sysconf("SC_CLK_TCK")
    percentages = [(b["cpu_ticks"] - a["cpu_ticks"]) / hz / (b["monotonic"] - a["monotonic"]) * 100
                   for a, b in zip(samples, samples[1:]) if b["monotonic"] > a["monotonic"]]
    actual["resources"] = {"rss_max_bytes": max(row["rss_bytes"] for row in samples),
                            "cpu_peak_percent_of_one_core": round(max(percentages), 3),
                            "cpu_mean_percent_of_one_core": round((samples[-1]["cpu_ticks"] - samples[0]["cpu_ticks"]) / hz /
                                                                    (samples[-1]["monotonic"] - samples[0]["monotonic"]) * 100, 3),
                            "guest_memory_available_min_bytes": min(row["memory_available_bytes"] for row in samples),
                            "samples": len(samples)}
    return actual


def count_alerts(path):
    counts = Counter()
    with path.open("rb") as source:
        for line in source:
            event = json.loads(line)
            if event.get("event_type") == "alert":
                counts[str(event["alert"]["signature_id"])] += 1
    return counts


def offline(path, label):
    output = WORK / ("offline-" + label);output.mkdir()
    result = run(["/usr/bin/suricata", "-c", "/etc/suricata/suricata.yaml", "-S", str(RULES), "-r", str(path),
                  "-l", str(output), "--runmode", "single", "--init-errors-fatal", "--set", "unix-command.enabled=no"], timeout=300)
    (output / "engine.log").write_text(result)
    return count_alerts(output / "eve.json")


def offline_corpus():
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    results = []
    for case in manifest["cases"]:
        counts = offline(CORPUS / case["pcap_file"], case["case_id"])
        for expected in case["expected_alerts"]:
            assert expected["minimum"] <= counts[str(expected["sid"])] <= expected["maximum"], (case["case_id"], counts)
        for forbidden in case["forbidden_alerts"]:
            assert counts[str(forbidden["sid"])] == 0, (case["case_id"], counts)
        results.append({"case_id": case["case_id"], "status": "passed", "alert_counts": dict(counts)})
        print("offline " + case["case_id"] + " passed", file=sys.stderr, flush=True)
    return results


def client(*arguments):
    result = subprocess.run([*CLI, *arguments, "--json"], capture_output=True, text=True, timeout=100)
    if result.returncode not in (0, 1, 2, 3) or not result.stdout.strip().startswith("{"):
        raise RuntimeError("service-user alert command failed: " + result.stderr[-1000:])
    return result.returncode, json.loads(result.stdout)


def drain(collector, *, timeout=120):
    deadline = time.monotonic() + timeout
    runs, peak, pressured = 0, 0, False
    while time.monotonic() < deadline:
        code, value = client("run")
        runs += 1
        collection, delivery = value["collection"], value["delivery"]
        peak = max(peak, value["health"]["pending"])
        if collection.get("status") == "source-error":
            assert "outbox is full" in collection.get("error", ""), collection
            pressured = True
        assert delivery["dead_lettered"] == 0
        _, status = client("status")
        if status["delivery"]["pending"] == 0 and status["checkpoint"]["pending"] is None:
            # There may be more than one bounded scan of complete EVE records.
            offset = status["checkpoint"]["cursor"]["offset"]
            if offset >= EVE.stat().st_size:
                return {"drain_seconds": round(timeout - (deadline - time.monotonic()), 3), "runs": runs,
                        "pending_after_drain": 0, "pending_peak_after_batch": peak,
                        "backpressure_observed": pressured, "collector_unique_events": len(collector.events),
                        "collector_duplicates": collector.duplicates, "manual_batch_size": 100}
    raise RuntimeError("bounded alert drain did not reach the source EOF")


def live_counts(start, end):
    all_alerts, selected = Counter(), Counter()
    for _, event in iter_eve(start, end):
        if event.get("event_type") != "alert":
            continue
        sid = str(event["alert"]["signature_id"])
        all_alerts[sid] += 1
        if event.get("in_iface") == SENSOR_INTERFACE and event["alert"].get("severity") in (1, 2):
            selected[sid] += 1
    return all_alerts, selected


def assessment(sent, received, decoded, drops, expected, observed, requested_pps, achieved_pps):
    if type(sent) is not int or sent <= 0 or not 0 <= decoded <= received <= sent or drops < 0:
        raise ValueError("packet measurements are inconsistent or contaminated")
    mismatches = {str(sid): {"expected": count, "observed": observed.get(str(sid), 0)}
                  for sid, count in expected.items() if observed.get(str(sid), 0) != count}
    missing = sent - decoded
    clean = received == decoded == sent and drops == 0 and not mismatches
    achieved = achieved_pps >= requested_pps * .9
    return {"status": "clean" if clean and achieved else "injector-limited" if clean else "degraded",
            "capture_accounting_clean": clean, "requested_rate_achieved": achieved,
            "undecoded_packets": missing, "undecoded_percent_of_sent": round(missing / sent * 100, 6),
            "kernel_drop_percent_of_sent": round(drops / sent * 100, 6), "primary_alert_mismatches": mismatches}


def profile_run(name, pps, metadata, expected, collector):
    engine_offset, before, health = start_sensor()
    drain(collector)
    start = EVE.stat().st_size
    received_before = int(Path(f"/sys/class/net/{SENSOR_INTERFACE}/statistics/rx_packets").read_text())
    pid = int(support.service(SENSOR)["MainPID"])
    actual = replay(WORK / metadata["pcap_file"], pps, pid)
    quiet_stats(engine_offset)
    # Graceful shutdown publishes the synchronized final worker totals. Use
    # those totals instead of treating a stale periodic EVE sample as final.
    stop_sensor()
    after = latest_stats(engine_offset)
    end = EVE.stat().st_size
    received = int(Path(f"/sys/class/net/{SENSOR_INTERFACE}/statistics/rx_packets").read_text()) - received_before
    assert actual["sent_packets"] == metadata["packets"] and actual["sent_l2_bytes"] == metadata["l2_packet_bytes"]
    delta = {key: after["counters"].get(key, 0) - before["counters"].get(key, 0)
             for key in set(after["counters"]) | set(before["counters"])}
    observed, selected = live_counts(start, end)
    result = assessment(metadata["packets"], received, delta["decoder.pkts"], delta.get("capture.kernel_drops", 0),
                        expected, observed, pps, actual["achieved_pps"])
    ids_before = set(collector.events)
    delivery = drain(collector)
    accepted = Counter(str(event["alert"]["signature_id"]) for event_id, event in collector.events.items() if event_id not in ids_before)
    assert accepted == selected, {"expected_forwarded": dict(selected), "accepted": dict(accepted)}
    assert actual["resources"]["rss_max_bytes"] <= MAX_RSS_BYTES
    value = {"name": name, "requested_pps": pps, **actual, "metadata": metadata,
            "interface_received_packets": received, "suricata_counter_deltas": delta,
            "counter_measurement": "settled-startup-baseline-to-graceful-shutdown-totals",
            "before_stats": before, "after_stats": after,
            "offline_primary_alerts": expected, "live_alert_counts": dict(observed),
            "selected_for_delivery": dict(selected), "delivery": delivery,
            "assessment": result, "startup_health": health}
    (WORK / (name + ".profile.json")).write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    return value


def pressure_run(metadata, collector):
    engine_offset, before, _ = start_sensor()
    drain(collector)
    start = EVE.stat().st_size
    actual = replay(WORK / metadata["pcap_file"], 1000, int(support.service(SENSOR)["MainPID"]))
    quiet_stats(engine_offset)
    stop_sensor()
    after = latest_stats(engine_offset)
    observed, selected = live_counts(start, EVE.stat().st_size)
    assert actual["sent_packets"] == metadata["packets"] == observed[str(packets.CANARY_SID)]
    assert after["counters"]["decoder.pkts"] - before["counters"]["decoder.pkts"] == metadata["packets"]
    assert after["counters"].get("capture.kernel_drops", 0) == before["counters"].get("capture.kernel_drops", 0)
    # Collect without delivery until the durable 1000-item outbox refuses more.
    refused = False
    for _ in range(4):
        result = subprocess.run([*CLI, "collect", "--json"], capture_output=True, text=True, timeout=100)
        if result.returncode == 3:
            assert "outbox is full" in result.stderr
            refused = True
            break
        assert result.returncode == 0, result.stderr
    _, status = client("status")
    assert refused and status["delivery"]["pending"] == 1000 and status["checkpoint"]["pending"] is not None
    pending_intent_sequence = status["checkpoint"]["pending"]["event"]["sequence"]
    ids_before = set(collector.events)
    delivered = drain(collector, timeout=180)
    accepted = Counter(str(event["alert"]["signature_id"]) for event_id, event in collector.events.items() if event_id not in ids_before)
    assert accepted == selected and accepted[str(packets.CANARY_SID)] == metadata["packets"]
    _, final = client("status")
    assert final["checkpoint"]["sequence"] >= pending_intent_sequence and final["checkpoint"]["pending"] is None
    assert final["checkpoint"]["gap_count"] == 0
    return {"injected_canaries": metadata["packets"], "outbox_limit_reached": 1000,
            "enqueue_intent_preserved": True, "resumed_all_canaries": accepted[str(packets.CANARY_SID)],
            "dead_letters": final["delivery"]["dead_letters"], "delivery": delivered,
            "source_gap_count": final["checkpoint"]["gap_count"]}


def qualify(check, rules):
    assert socket.gethostname() == "meercata-ids-load-vm"
    assert not WORK.exists() and not EVE.exists()
    assert not Path("/var/lib/meercata/alerts/checkpoint.json").exists()
    assert not list(Path("/var/lib/meercata/alerts/outbox").iterdir())
    assert not list(Path("/var/lib/meercata/alerts/dead-letter").iterdir())
    assert support.service(SENSOR)["UnitFileState"] == "disabled"
    assert support.service("meercata-alert-delivery.timer")["UnitFileState"] == "disabled"
    original = support.inventory()
    assert support.monitor_inventory() == {}
    WORK.mkdir(mode=0o700)
    original_config = CONFIG.read_bytes()
    topology_ready = False
    support.installed_imports()
    from meercata.monitor_tls_qualifier import _Collector, _CollectorState, _generate_pki
    pki = _generate_pki(WORK / "pki", serial=2801, name="IDS load guest collector")
    token = "ids-load-qualification-token-00000000000000"
    support.credential(TOKEN, (token + "\n").encode())
    support.credential(CA, pki["ca_cert"].read_bytes())
    with CONFIG.open("ab") as stream:
        stream.write((f'\n[monitor_delivery]\nendpoint="https://localhost:18443/v1/meercata-events"\n'
                      f'token_file="{TOKEN}"\nca_file="{CA}"\ntimeout_seconds=2\n'
                      'max_attempts=8\nbase_retry_seconds=2\nmax_retry_seconds=8\nbatch_size=100\n'
                      '[alert_forwarding]\nmax_priority=2\n').encode())
    protected = support.inventory()
    profiles = []
    try:
        topology = configure_topology();topology_ready = True
        check("load.topology", topology)
        corpus_results = offline_corpus()
        check("load.reviewed-corpus", {"cases": corpus_results, "passed_cases": len(corpus_results)})
        data, references = {}, {}
        for name, pps, blocks in PROFILES:
            metadata = packets.build_profile(CORPUS, WORK / (name + ".pcap"), blocks)
            reference = offline(WORK / metadata["pcap_file"], name)
            primary = {str(sid): reference[str(sid)] for sid in packets.ORACLE_SIDS}
            assert primary == metadata["expected_primary_alerts"], (name, primary, metadata["expected_primary_alerts"])
            data[name], references[name] = metadata, primary
            print("reference " + name + " passed", file=sys.stderr, flush=True)
        check("load.profile-oracles", {"profiles": len(data), "independent_offline_references": True,
                                       "live_tcp_ack_and_close": True, "canary_rule_is_supplemental": True})
        pressure = packets.build_canary_burst(WORK / "queue-pressure.pcap")
        collector = _CollectorState(token)
        with _Collector(collector, pki["server_cert"], pki["server_key"], port=18443):
            for name, pps, _ in PROFILES:
                value = profile_run(name, pps, data[name], references[name], collector)
                profiles.append(value)
                check("load.profile." + name, {"assessment": value["assessment"], "achieved_pps": value["achieved_pps"],
                                              "rss_max_bytes": value["resources"]["rss_max_bytes"]})
            assert all(row["assessment"]["status"] == "clean" for row in profiles[:2]), "low-rate correctness baseline failed"
            check("load.alert-pressure", pressure_run(pressure, collector))
        assert support.inventory() == protected and support.monitor_inventory() == {}
        check("load.integrity", {"package_config_rules_unchanged": True, "monitor_data_unchanged": True})
    finally:
        # This cleanup is restricted to the previously guarded disposable guest.
        subprocess.run(["/usr/bin/systemctl", "stop", SENSOR], capture_output=True, timeout=90)
        if topology_ready:
            cleanup_topology()
        CONFIG.write_bytes(original_config)
        TOKEN.unlink(missing_ok=True);CA.unlink(missing_ok=True)
        for path in (WORK / "pki").iterdir():
            path.unlink()
        (WORK / "pki").rmdir()
    assert support.inventory() == original and support.monitor_inventory() == {}
    assert not Path("/sys/class/net" + "/" + SENSOR_INTERFACE).exists()
    assert NAMESPACE not in run(["/usr/sbin/ip", "netns", "list"])
    assert support.service(SENSOR)["ActiveState"] == "inactive"
    assert support.service(SENSOR)["UnitFileState"] == "disabled"
    check("load.cleanup", {"sensor_disabled_and_stopped": True, "topology_removed": True,
                           "configuration_restored": True, "temporary_credentials_removed": True})
    clean = [row for row in profiles if row["assessment"]["status"] == "clean"]
    return {"status": "ids-full-ruleset-load-vm-profiled", "profiles": profiles,
            "highest_clean_requested_pps": max(row["requested_pps"] for row in clean),
            "highest_clean_achieved_pps": max(row["achieved_pps"] for row in clean),
            "rules": rules, "offline_corpus": corpus_results}


class Checks:
    def __init__(self):
        self.rows = []

    def __call__(self, name, details):
        self.rows.append({"check_id": name, "status": "passed", "details": details})
        print(name + " passed", file=sys.stderr, flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser()
    parser.add_argument("--confirmation", required=True)
    parser.add_argument("--image-sha512", required=True)
    parser.add_argument("--package-sha256", required=True)
    parser.add_argument("--rules-sha256", required=True)
    args = parser.parse_args(argv)
    check = Checks()
    try:
        if args.confirmation != CONFIRMATION:
            raise ValueError("invalid disposable IDS load VM confirmation")
        platform = platform_guard(PLATFORM_CONFIRMATION, args.image_sha512)
        if args.package_sha256 != PACKAGE_SHA256:
            raise ValueError("IDS load gate requires the qualified dev27 revision-2 artifact")
        package = support.installed(args.package_sha256)
        check("platform.package", {"platform": platform, "package": package})
        rules = verify_rules(args.rules_sha256)
        check("rules.full-snapshot", rules)
        result = qualify(check, rules)
        print(json.dumps({"schema_version": 1, "project_version": "2.0.0.dev27", **result,
                          "platform": platform, "package": package, "checks": check.rows,
                          "tool_sha256": {path.name: digest(path) for path in (Path(__file__), Path(packets.__file__))},
                          "limitations": [
                              "Four-vCPU 4-GiB VM, two AF_PACKET workers and a guest-only veth; this is not physical NIC or deployment capacity.",
                              "Ten-second, tiny-frame benign-dominant synthetic profiles, not a representative production traffic mix or soak.",
                              "Capture measurement pauses alert delivery, followed by bounded manual service-user drains with batch_size=100; scheduled throughput is not established.",
                              "Four ET/Open oracle identities and a supplemental private canary measure this corpus, not complete detection coverage.",
                              "Collector is guest loopback. Real operator notification routing, hardware tuning, sustained storage pressure and release operations remain open.",
                              "Public IPS activation and live rule promotion remain gated.",
                          ]}, sort_keys=True))
        return 0
    except Exception as exc:
        print(json.dumps({"schema_version": 1, "status": "failed", "checks": check.rows,
                          "error": f"{type(exc).__name__}: {exc}"}, sort_keys=True))
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
