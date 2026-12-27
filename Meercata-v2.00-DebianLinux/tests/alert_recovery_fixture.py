"""Exercise recovery scenarios with isolated test queues and simulated delivery."""
from collections import Counter
from dataclasses import replace
import os
from pathlib import Path
import sys
import time
import tomllib

from meercata import monitor_delivery as delivery
from meercata.alert_delivery import _resume
from meercata.locking import ControllerLock
from meercata.paths import MeercataPaths

INTERFACE = "eth1"
PATHS = MeercataPaths.production()


class Review(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise Review(message)


def note(text):
    print(text, file=sys.stderr, flush=True)


def inventory(forwarder, completed=()):
    state = forwarder._read_state()
    check(state and state["interface"] == INTERFACE and state["gap_count"] == 0,
          "Checkpoint requires review.")
    source, _ = _resume(Path(state["eve_path"]), state["cursor"])
    source.close()
    locations = forwarder.outbox.locations
    receipts = delivery._read_receipts(locations.receipts_file)
    jobs, rejected = {}, []
    stats = Counter()
    for kind, directory, maximum in (
            ("dead", locations.dead_letter_dir, delivery.MAX_DEAD_LETTERS),
            ("outbox", locations.outbox_dir, delivery.MAX_OUTBOX_ITEMS)):
        for path in delivery._list_envelopes(directory, maximum):
            env = delivery._read_envelope(path)
            event, eid = env["event"], env["event_id"]
            check(event["event"] == "ids-alert" and event["interface"] == INTERFACE
                  and event["source"]["forwarder_id"] == state["forwarder_id"]
                  and path == delivery._envelope_path(directory, env["sequence"], eid)
                  and eid not in jobs, "Unexpected source, filename or duplicate event.")
            jobs[eid] = env["sequence"]
            rec = receipts.get(eid)
            if rec is None:
                check(kind == "outbox" and env["attempts"] == 0 and not env["last_error"],
                      "Unexplained delivery attempt.")
                stats["unsent"] += 1
            else:
                auth = rec["http_status"] == 401 and rec["result_code"] == "remote-rejected" and rec["attempts"] == 1
                exhausted = (3250 <= env["sequence"] <= 3267 and rec["attempts"] == 8
                             and ((rec["result_code"] == "transport-error" and rec["http_status"] is None)
                                  or (rec["result_code"] == "remote-retryable" and rec["http_status"] in
                                      (408,425,429,*range(500,600)))))
                check(rec["status"] == "dead-letter" and (auth or exhausted)
                      and rec["sequence"] == env["sequence"] and env["last_error"] == rec["result_code"]
                      and env["attempts"] == rec["attempts"],
                      f"Unexpected failure class at sequence {env['sequence']}, HTTP {rec['http_status']}, attempts {rec['attempts']}.")
                rejected.append((kind, path, env))
                stats[str(rec["http_status"] or "transport-error")] += 1
    # Include already delivered sequences. An earlier outage left holes in the
    # middle of the receiver's history, so queued sequences alone are not contiguous.
    delivered = [rec["sequence"] for rec in receipts.values()
                 if rec["status"] == "delivered" and rec["sequence"] not in completed]
    sequences = sorted([*jobs.values(), *completed, *delivered])
    check(sequences == list(range(state["sequence"]-len(sequences)+1, state["sequence"]+1)),
          "Queue sequence is discontinuous.")
    if state["pending"]:
        pending = state["pending"]["event"]
        check(pending["interface"] == INTERFACE and delivery._event_id(pending) not in jobs,
              "Pending enqueue needs review.")
    return jobs, rejected, dict(stats)


class StopOnFailure:
    def __init__(self, transport, config, token):
        self.transport, self.config, self.token = transport, config, token

    def send(self, config, token, event_id, event):
        check(replace(config, batch_size=self.config.batch_size) == self.config
              and token == self.token and event["interface"] == INTERFACE, "Sender binding changed.")
        result = self.transport.send(config, token, event_id, event)
        check(result.delivered, f"HTTPS delivery stopped ({result.code}, HTTP {result.http_status}).")
        return result


def protect(f, limit=None):
    check(f.paths != PATHS, "Only isolated test queues are supported.")
    box = f.outbox
    config = box.config_loader(f.paths)
    token = delivery._read_token(config.token_file, production=f.paths == PATHS)
    box.transport = StopOnFailure(box.transport, config, token)
    if limit:
        box.config_loader = lambda _: replace(config, batch_size=limit)


def authorize(box, entries):
    """Match explicit retry semantics, including the failed move at a full queue."""
    loc = box.locations
    lock = ControllerLock(loc.lock_file)
    lock.acquire("authorized-secops-retry")
    with lock:
        receipts = delivery._read_receipts(loc.receipts_file)
        for kind, path, env in entries:
            eid = env["event_id"]
            check(delivery._read_envelope(path) == env and receipts[eid]["status"] == "dead-letter",
                  "Queue changed during recovery.")
            rec = delivery._receipt(env, "requeued", env["attempts"],
                                    delivery.DeliveryResult(False, True, "operator-retry"), int(time.time()))
            delivery._append_receipt(loc.receipts_file, rec)
            receipts[eid] = rec
            if kind == "outbox":
                # The receipt was committed before the move into a full dead-letter directory.
                # This file already occupies its original outbox slot.
                reset = dict(env, attempts=0, next_attempt_epoch=0, last_error=None)
                delivery._atomic_json_write(path, delivery._validate_envelope(reset))
        delivery._reconcile_requeued(loc, receipts)


def drain(box):
    count = 0
    while True:
        result = box.deliver()
        count += result["delivered"]
        check(not result["retried"] and not result["dead_lettered"]
              and (result["delivered"] or not result["pending"]), "Delivery made no progress.")
        if not result["pending"]:
            return count


def first_alert(f, jobs):
    current, failures, _ = inventory(f)
    check(current == jobs, "Queue changed since backup.")
    blocked = [row for row in failures if row[0] == "outbox"]
    check(len(blocked) == 1 and blocked[0][2]["sequence"] == min(
        delivery._read_envelope(p)["sequence"] for p in
        delivery._list_envelopes(f.outbox.locations.outbox_dir, delivery.MAX_OUTBOX_ITEMS)),
        "The interrupted move is not at the front of the outbox.")
    protect(f, 1)
    authorize(f.outbox, blocked)
    result = f.outbox.deliver()
    eid = blocked[0][2]["event_id"]
    check(result["delivered"] == 1 and
          delivery._read_receipts(f.outbox.locations.receipts_file)[eid]["status"] == "delivered",
          "First sender receipt missing.")
    return eid


def remaining_alerts(f, jobs, first):
    protect(f)
    current, failures, _ = inventory(f, [jobs[first]])
    check(current == {k:v for k,v in jobs.items() if k != first} and
          all(kind=="dead" for kind, _, _ in failures), "Unverified queue changes.")
    count = drain(f.outbox)
    note(f"Pending outbox drained. Retrying {len(failures)} saved rejections.")
    for i in range(0, len(failures), 100):
        batch = failures[i:i+100]
        authorize(f.outbox, batch)
        check(drain(f.outbox) == len(batch), "Incomplete retry batch.")
        count += len(batch)
        if count % 500 == 499:
            note(f"Delivered {count+1}/{len(jobs)} saved alerts.")
    receipts = delivery._read_receipts(f.outbox.locations.receipts_file)
    check(count+1 == len(jobs) and all(receipts.get(eid,{}).get("status") == "delivered" for eid in jobs),
          "Missing sender receipts.")
    return count+1


def archive(f):
    # Archive only at a clean delivery boundary, never lose active reconciliation records.
    loc = f.outbox.locations
    lock = ControllerLock(loc.lock_file)
    lock.acquire("secops-receipt-archive")
    with lock:
        check(not delivery._list_envelopes(loc.outbox_dir, delivery.MAX_OUTBOX_ITEMS)
              and not delivery._list_envelopes(loc.dead_letter_dir, delivery.MAX_DEAD_LETTERS),
              "Cannot archive receipts while deliveries are outstanding.")
        receipts = delivery._read_receipts(loc.receipts_file)
        pending = f._read_state()["pending"]
        check(not pending or delivery._event_id(pending["event"]) not in receipts,
              "A pending enqueue still depends on these receipts.")
        path = loc.receipts_file
        check(path.is_file() and not path.is_symlink() and all(
            rec["status"] == "delivered" for rec in receipts.values()), "Unresolved receipts.")
        target = path.with_name(path.name+f".recovery-{time.time_ns()}")
        check(not target.exists(), "Receipt archive collision.")
        os.rename(path, target)
        delivery._sync_directory(path.parent)
        return str(target)


def catch_up(f):
    protect(f)
    start = f._read_state()
    path = Path(start["eve_path"])
    mark = path.stat()
    cursor = start["cursor"]
    check((cursor["device"],cursor["inode"]) == (mark.st_dev,mark.st_ino) or
          (cursor["device"],cursor["inode"]) == (path.with_name(path.name+".1").stat().st_dev,
                                                  path.with_name(path.name+".1").stat().st_ino),
          "The saved log is no longer available.")
    result = {"archives":[archive(f)], "delivered":0, "ids":[]}
    boundary = start["sequence"]
    def verify(end):
        receipts = delivery._read_receipts(f.outbox.locations.receipts_file)
        check(sorted(row["sequence"] for row in receipts.values() if row["status"]=="delivered")
              == list(range(boundary+1,end+1)), "Missing catch-up receipts.")
        result["ids"].extend(receipts)
    previous = 0
    for _ in range(1800):
        f.collect()
        result["delivered"] += drain(f.outbox)
        state = f._read_state()
        cursor = state["cursor"]
        check(state["forwarder_id"] == start["forwarder_id"] and not state["pending"]
              and state["gap_count"] == 0 and state["sequence"] == start["sequence"]+result["delivered"],
              "Checkpoint sequence or source changed.")
        if result["delivered"]-previous >= 500:
            previous = result["delivered"]
            note(f'Catch-up delivered {previous} unread alerts.')
        if (cursor["device"],cursor["inode"]) == (mark.st_dev,mark.st_ino) and cursor["offset"] >= mark.st_size:
            verify(state["sequence"])
            result.update(sequence=state["sequence"], gap_count=state["gap_count"], cursor=cursor["offset"],
                          unread_bytes_at_finish=max(0,path.stat().st_size-cursor["offset"]))
            health = f.outbox.health()
            check(health["exit_code"] == 0 and not health["pending"] and not health["dead_letters"],
                  "Delivery health is not clear.")
            result["health"] = health["status"]
            return result
        if state["sequence"] - boundary >= 1800:
            verify(state["sequence"])
            result["archives"].append(archive(f))
            boundary = state["sequence"]
    raise Review("Catch-up budget exhausted. The checkpoint was preserved.")


def policy(original, rotation):
    old = tomllib.loads(original.decode())
    check("alert_forwarding" not in old and "batch_size" not in old["monitor_delivery"]
          and original.count(b"[monitor_delivery]") == 1, "Review current forwarding policy.")
    new = original.replace(b"[monitor_delivery]", b"[monitor_delivery]\nbatch_size = 60")
    new = new.rstrip()+b"\n\n[alert_forwarding]\nmax_priority = 3\n"
    old["monitor_delivery"]["batch_size"] = 60
    old["alert_forwarding"] = {"max_priority":3}
    check(tomllib.loads(new.decode()) == old, "Unsafe configuration change.")
    stanza = b"/var/log/meercata/alerts/delivery-receipts.jsonl {\n    su meercata meercata\n"
    rule = stanza+b"    weekly\n    size 4M\n"
    check(rotation.count(rule)==1, "Review the receipt rotation policy.")
    return new, rotation.replace(rule, stanza+b"    daily\n    maxsize 1M\n")
