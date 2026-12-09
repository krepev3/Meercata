# IDS detection delivery

Dev27 forwards selected Suricata detections through verified HTTPS. Health
transitions retain their existing queue. IDS detection state, pending alerts,
dead letters and delivery receipts live separately in the service-owned
`/var/lib/meercata/alerts`, `/var/log/meercata/alerts` and `/run/meercata/alerts`.
The worker runs as `meercata` without sudo or sensor control privileges.

## Destination and configuration

The destination uses the existing `[monitor_delivery]` HTTPS collector contract.
Configure its endpoint and install its bearer token separately as root:meercata
mode 0640 under `/etc/meercata/credentials`. Use `ca_file` for a private CA, or
omit it to use the system trust store. The same collector can receive both
health transitions and IDS detections; it must route on `event.event`.

```toml
[alert_forwarding]
max_priority = 2
```

P1 and P2 detections on the configured `health.interface` are selected by default.
Choose 1 through 4 to change the inclusive priority cutoff. Only IDS mode is
supported. Each exported detection includes bounded signature/category/action,
priority, timestamp, IP/port/protocol metadata, interface and source position.
Packet payloads, application objects and arbitrary EVE fields are excluded.
See `schemas/ids-alert-delivery-v1.schema.json` for the HTTPS envelope's `event`
member. These network addresses can identify monitored systems; configure the
collector accordingly.

The POST body is `{"schema_version":1,"source":"meercata","event_id":"…","event":{…}}`.
The `event` discriminator is `ids-alert`. HTTP headers include a bearer token and
`Idempotency-Key` equal to the event ID. The collector must durably accept each
ID once and return a successful 2xx response, including for repeats. Redirects
are refused. TLS CA/hostname verification remains enabled. A timeout after remote
acceptance can cause a repeat request; delivery is at least once, and collector
idempotency is required. Separate packets with identical signatures remain
separate detections.

## Operation

After installation and sensor/collector configuration, run the following as the
service account through an administrator's normal account-switching mechanism:

```text
meercata alert-delivery collect --json
meercata alert-delivery run --json
meercata alert-delivery deliver --json
meercata alert-delivery status --json
meercata alert-delivery health --json
meercata alert-delivery dead-letters --limit 20 --json
meercata alert-delivery retry EVENT_ID --json
```

The first collection initializes at the current EVE EOF, excluding history and
any existing partial line. Later runs resume across worker restarts. `collect`
only reads EVE and queues detections; `run` also sends due alerts. `deliver`
sends already queued alerts without reading EVE. The terminal menu exposes
status/health/dead letters and a default-no confirmed run under **2 → 9**.
The service's private state is deliberately unavailable to ordinary operators;
menu requests still require the caller's existing filesystem permissions.

Enable `meercata-alert-delivery.timer` as an administrator to run every minute.
Debian revision 2 schedules its first run one minute after timer activation,
including after stop/re-enable in the same boot, with the configured scheduling
jitter. The timer does not rely on a previously retained oneshot timestamp.
Installation enables or starts no service. Scheduled runs have a 75-second
systemd limit; delivery starts no new HTTP request after its 20-second work
budget and allows an in-flight request its configured timeout. Token and CA
files are reread on each delivery run. Package removal stops the timer/worker
and preserves state, receipts and configuration.

## Restart, outage and source gaps

Before enqueueing a selected record, the worker persists its complete enqueue
intent. It advances the cursor only after the outbox confirms durable storage.
Restart reuses that intent's event ID, including when the remote delivery already
completed. Outbox pressure leaves the cursor/intent pending, while `run` still
attempts delivery of previously queued records.

Each collection scans at most 8 MiB and 1,000 complete lines. Complete malformed,
nonfinite or oversized JSON lines are skipped. Partial lines wait for completion;
oversized lines are discarded in bounded pieces. Log rotation must use
rename/create and retain the previous uncompressed inode as `eve.json.1` until
it is drained. The worker drains that file before opening the current EVE log
at zero. It refuses missing/overwritten source generations, truncation detected
at the checkpoint boundary, and configuration changes instead of silently
advancing. Symlinked sources are refused. Copytruncate is unsupported; boundary
hash checks cannot detect every possible in-place rewrite.

After diagnosing a source gap, an administrator may explicitly abandon unread
source data and resume from current EOF using:

```text
meercata alert-delivery resync --acknowledge-gap --json
```

This preserves the forwarding identity/sequence and increments the checkpoint's
gap count. It does not discard queued events or pending enqueue intent. This
acknowledges missing data; it cannot reconstruct logs that are no longer retained.

Transport errors and HTTP 408/425/429/5xx use bounded exponential retry. Permanent
rejection or attempt exhaustion retains the alert as a dead letter. Correct the
destination/credentials, inspect the preserved alert and use `retry EVENT_ID`
to authorize a new attempt cycle with the original idempotency key. The retry
receipt is persisted before moving the alert, so interruption can be recovered
on the next delivery run. There are at most 1,000 pending and 1,000 dead letters;
full storage requires operator attention. Receipt rotation is packaged.
The current receipt journal is limited to 10,000 entries or 8 MiB; delivery
pauses with preserved queue data when rotation is required. Set deployment
rotation frequency for the expected alert rate and monitor worker failures.

Delivery health uses the existing warning/critical queue count and age thresholds,
reports retries as degraded and dead letters as critical. A scheduled run exits
nonzero for unhealthy delivery or source errors. Source errors do not prevent
already queued alerts from being sent. Check timer/service failures as part of
deployment monitoring. `health` concerns the queue; it does not prove the source
is current or that downstream operator notifications have reached a person.

## Validation boundary

`python3 -m meercata.alert_delivery_qualifier` exercises the normal configuration,
token/CA loaders and HTTPS transport against a temporary local TLS collector.
It covers P1/P2 selection, queue separation, checkpoint restart, acknowledgement
loss and collector deduplication, TLS hostname refusal, durable outage backoff,
recovery, credential rejection and explicit retry. Unit tests additionally cover
SIGKILL after enqueue, partial/oversized lines, rename rotation, gaps, queue
pressure and interrupted retry. This is local validation with synthetic EVE
metadata. Real collector authorization/notification routing, installed scheduling,
full-ruleset capacity and extended soak remain deployment acceptance gates.
The separate [installed VM procedure](IDS-ALERT-DELIVERY-VM.md) qualifies the stock
worker, repeated timer firings/reactivation, least-privilege access, retention,
bounded ENOSPC, real detection delivery and reboot against a pinned package.
