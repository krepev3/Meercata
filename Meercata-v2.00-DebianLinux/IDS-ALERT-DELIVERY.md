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

For SEC//OPS, use the full HTTPS events URL for your receiver. See the
[connector guide](SECOPS-HONEYPOT-CONNECTOR.md) for sensor registration
and connectivity checks. The IDS and health schedules are independent.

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

Inspect the configured API connection without opening private credentials or
queue state:

```text
meercata alert-delivery connection
meercata alert-delivery connection --json
```

The view shows the endpoint URL, API hostname, port/path, local Meercata hostname,
bearer-authentication method and token/CA file references. The token remains
hidden and is not read in the normal view. An explicit root-only reveal is available:

```text
meercata alert-delivery connection --show-token
```

In **2 → 9 → 5**, root can answer **y** to show the API key alongside the URL and
hostname. The default answer keeps it hidden; ordinary users cannot reveal it.
The reveal uses the same bounded credential reader and permission/format checks
as HTTPS delivery. Configuration details do not establish
live reachability; delivery health and receipts remain the delivery checks.
The terminal menu exposes the same view under **2 → 9 → 5**.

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

## Pause and resume automatic forwarding

Choose **Threat Monitoring / health events → IDS alert delivery** (**2 → 9**).
The header reads the timer and last worker result from systemd. The worker is
normally idle between runs. An active schedule alone does not prove delivery.

| Menu | Command | Effect |
| --- | --- | --- |
| 2 → 9 → 6 | `meercata alert-delivery pause` | Stop scheduling and wait for an in-flight delivery to finish. |
| 2 → 9 → 7 | `meercata alert-delivery resume` | Verify the destination and run the service once before starting the timer. |
| 2 → 9 → 8 | `meercata alert-delivery forwarding-status` | Inspect the schedule, boot setting, worker result, timestamps and last available batch counts. |

Use a root terminal for changes. Enter cancels the prompt. For automation,
`--yes` confirms a change and `--json` requests machine-readable output.
Changing state with `--json` requires `--yes`. Repeating an already completed
action leaves the schedule unchanged and sends no additional alerts.

Before removing a SEC//OPS registration, pause and confirm the worker is
idle. Capture continues and unread detections remain in EVE. Manual delivery
is still possible. Resume before unread logs rotate beyond the retained
generation. These commands preserve boot enablement, so an enabled timer
will start again at the next boot.

Pair the new sensor under **2 → 9 → 5 → 2** and activate it in SEC//OPS.
Finish an interrupted pairing under **2 → 9 → 5 → 6**. On resume, check
the verified sensor ID, host and interface before confirming. SEC//OPS
receives queued and unread alerts under the active registration. For a
custom HTTPS endpoint without the SEC//OPS pairing route, the prompt
identifies the untested receiver. Resume runs the worker as `meercata`.

The worker returns the worse of collection and queue health. For example,
60 of 60 deliveries can succeed while an old dead letter still causes exit
code 2. If the journal is readable, the menu shows the counts from that
specific worker invocation. Use **2 → 9 → 2** for current queue health.

Resume allows a degraded or critical queue to drain when the new worker
collected successfully and delivered every attempted alert. A verified
SEC//OPS connection with only historical dead letters can also resume.
New rejections, retries, a source error or an unexplained failed run leave
the timer stopped for review. Dead letters require a separate explicit
retry. Resume preserves the checkpoint.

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

The current Kali distribution policy needs delaycompress for that retained
uncompressed generation. See the [EVE rotation preflight and root procedure](IDS-EVE-ROTATION.md).
The temporary-log fixture confirms this requirement; real host rotation and
reopen/readability continuity are separate qualification steps.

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
pauses with preserved queue data when rotation is required. The alert receipt
policy rotates daily and also requests rotation above 1 MiB whenever logrotate
runs. A daily scheduler can still hit the record limit during a busy day.
Choose a shorter check interval on high-volume senders and monitor worker
failures. The monitor channel has its own rotation policy.

### Restoring delivery after a key change

An active pairing proves the sensor ID, interface and key. Check the most
recent alert worker result and queue health separately. A full dead-letter
directory can leave a final rejection recorded in the receipt log while its
envelope still occupies an outbox slot. When both queues are full, preserve
the checkpoint, both directories and the receipt journal together. Compare
event IDs against all receiver registrations before replaying previously
rejected alerts. A new sensor ID has a separate deduplication scope.

Confirm delivery of a saved event using its original event ID and the
receiver's stored payload. Retain the original EVE position and verify that
the previous inode remains readable until the worker catches up. Resync
skips unread alerts and does not resolve full queues. Verify a scheduled
delivery and a healthy empty queue after recovery.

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

## Capture reporting

Dev36 can send a current AF_PACKET sample to the paired SEC//OPS Honeypot
API every ten seconds. Enable this separately on a sensor with active automatic
alert forwarding and a receiver supporting `POST /api/honeypot/meercata/capture`.

    systemctl enable --now meercata-capture-report.timer
    systemctl status meercata-capture-report.timer
    journalctl -u meercata-capture-report.service -n 10

Use `systemctl disable --now meercata-capture-report.timer` to turn off
capture reporting alone. The enabled timer follows the alert delivery timer
on pause and resume. A package install does not turn on either timer.
The worker runs as meercata, uses the existing read-only health socket
helper, and reads the current paired key and TLS settings on each invocation.
To send one sample manually, run `meercata alert-delivery capture-report --json`
as the service account. Keep the sensor clock synchronized with SEC//OPS.

The receiver derives the sensor name from the key and checks the interface.
Only the newest reading matters. A failed report is skipped and the next
scheduled sample is fresh. This channel does not queue alerts, acknowledge
deliveries, change capture settings or affect the normal one-minute batches.
After a restart or a missing interval the first sample establishes a baseline.
The dashboard distinguishes idle capture, unavailable counters, missing
reports and stale data from measured zero loss. Drop percentage uses the
change in AF_PACKET drops divided by the change in the packet counter, which
includes drops. TCP stream gaps and carrier signal quality are separate.

### Interface network details

Dev37 can add network settings to the same private capture report. Upgrade
SEC//OPS to support the optional `network` object first. Older receivers reject
unexpected fields. The opt-in belongs to the capture worker. Set the following
in `/etc/systemd/system/meercata-capture-report.service.d/50-network.conf`,
using the exact configured HTTPS event endpoint for the trusted receiver.

    [Service]
    Environment="MEERCATA_CAPTURE_NETWORK_ENDPOINT=https://receiver.example/api/honeypot/meercata/events"

Run `systemctl daemon-reload`. The next scheduled worker reads this setting.
An absent or mismatched value preserves the original counter-only report.
To stop sharing network settings, remove just this drop-in and reload systemd.
This leaves alert forwarding and capture active.

Open the external network globe in Honeypot and choose a sensor. The sender
reads only the configured interface. It uses sysfs for link state and type,
iproute2 for up to two addresses with prefixes per family and a default
gateway per family from the main table, and NetworkManager for up to four
per-link DNS servers. No host-wide resolver fallback, DNS queries, public
IP lookups, SSIDs, MAC fields or Wi-Fi secrets are sent. IPv6 addresses
may themselves contain device identifiers. Missing data is shown separately
from a down link. Settings describe local configuration and cannot establish
Internet or DNS reachability. Only fresh reports expose these fields to the
administrator. They do not enter the alert queue or event database.
