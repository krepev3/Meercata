# Local real-alert and timer check

This operator-run tool supports installed `2.0.0~dev28-3` and `2.0.0~dev29-2` with the Kali
distribution-service passive IDS running and no collector configured. It checks
three real detections against a disposable HTTPS receiver: one manual installed
worker delivery and two separate stock minute-timer deliveries.

The tool adds a temporary runtime worker override with private bind mounts for
controller configuration, credentials and queue/receipt directories. The worker
retains its installed command, service account and sandbox and reads the real
Suricata EVE log. The host controller file, original alert state, Suricata YAML
and rules stay in place. The running sensor is neither restarted nor retargeted.
The timer is started temporarily and remains disabled for boot.

The canary uses existing SID 2002157, the Skype User-Agent signature. Three
bounded ordinary HTTP requests to `http://example.com/` use that User-Agent
and the configured capture interface. No rules or payloads are installed.
The test matches the request's source port to a newly written EVE alert, then
finds its line SHA-256 in the collector event and matches that event's distinct
ID with its durable delivery receipt. P1/P2 selection, working IPv4 connectivity and the existing
signature are required. The tool also requires the installed `curl`, `openssl`
and `busctl` utilities.

From the project directory, run in the root terminal:

```bash
/usr/bin/meercata health --json &&
python3 tools/qualify_ids_alert_delivery_local.py \
  --confirmation 'TEST LOCAL MEERCATA IDS ALERT DELIVERY'
```

Allow roughly 3–5 minutes and keep the machine awake on the selected interface.
Progress appears while the minute timer waits. A successful report has status
`local-real-alert-timer-qualified`, three delivered canaries, two distinct timer
worker invocations, matching receipts and successful cleanup. The report and
private collector/worker evidence remain under
`/var/lib/meercata-local-alert-test`. Subsequent cleaned runs archive the previous
workspace before creating another.

The report records the actual installed package version and starting sensor
identity. The tool waits up to ten seconds for a brief controller-lock holder,
then holds that lock during the test. An enabled recovery guard reports
controller-busy while this qualification runs and resumes afterward; its timer,
policy and persistent budgets are preserved. Keep the capture link stable
during the delivery check.

On success, failure or an ordinary interrupt, cleanup stops the test timer and
worker, removes only the owned runtime override, reloads unit definitions and
checks preserved host file contents/ownership/modes and sensor identity. After
SIGKILL or a `cleanup-required` result, recover with:

```bash
python3 tools/qualify_ids_alert_delivery_local.py --cleanup \
  --confirmation 'TEST LOCAL MEERCATA IDS ALERT DELIVERY'
```

Recovery refuses an altered override or an ambiguous active unit without its
owned override. Inspect reported errors before retrying. Private fixture data
is retained for diagnosis. Existing collector configuration, enabled timers,
foreign overrides, changed installed payload or a concurrent controller mutation
are refused before the test starts.

This validates low-volume real detection delivery in an isolated worker
configuration and repeated stock scheduling. Production collector authorization,
human notification routing, sustained timer throughput, outage/rotation
continuity, load capacity and extended soak remain separate gates.

The 10 December 2026 Kali result
passed all three canary/receipt matches, two stock timer firings and cleanup.
The earlier failed timestamp-parser attempt is retained separately.

The 12 December post-Wi-Fi recovery retry
timed out waiting for the real canary, before timer checks. Its cleanup passed.
Root health subsequently reported critical capture loss, with EVE counters
showing drops after Wi-Fi reconnection. Check current health before retrying:
an active service and fresh EVE alone do not establish healthy packet capture.
The operator restart then restores healthy capture and real detection:
repeat root health is fully healthy and a fresh canary matches its EVE line.
The immediate startup socket snapshot failed before the first statistics
sample; the later repeat succeeds without an agent permission change.
The subsequent post-restart gate passed:
all three canaries have matching receipts, both stock timer workers completed
with zero pending/dead-letter work and gaps, and cleanup passed. The receiver
accepted 35 unique events with zero duplicate requests. Read-only follow-up
matches the four service-user worker invocations and observes fresh advancing
capture counters with zero drops.
These December 12 results predate the recovery guard. The
December 18 dev29-2 physical pilot
subsequently passed automatic recovery after Wi-Fi loss. The
19 December recovered-sensor delivery check
also passed on dev29-2: all three canaries have matching receipts, two stock
timer firings delivered 16 and 19 events, and one manual worker delivered one
event. The collector accepted 36 unique events with no duplicates, and no
pending work, dead letters or source gaps remained. All cleanup checks passed.
The delivery run preserved the process and its invocation, matching the latest
independently journal-verified automatic recovery. Read-only follow-up capture
and decoder counters continued advancing with zero drops. This completes the
local recovery/delivery checkpoint; the production destination remains unset.

After applying and validating [the delaycompress policy](IDS-EVE-ROTATION.md),
the extended real-rotation mode is:

```bash
python3 tools/qualify_ids_alert_delivery_local.py \
  --confirmation 'TEST LOCAL MEERCATA IDS ALERT DELIVERY' \
  --timer-runs 6 --rotate-logs
```

Allow about 8–12 minutes. This mode performs one real rotation of the Suricata
logs covered by /etc/logrotate.d/suricata. Before requesting rotation, it copies
and hashes all existing numbered archives that the 14-generation policy can
move or remove, including the oldest generation. Backups and a manifest remain
under the private workspace's rotation-backup directory. Custom historical
backup files outside the rotation patterns are untouched.

Normal logrotate state advances; the rotation itself is retained as ordinary
maintenance. It is not undone at test cleanup. The collector settings and
worker queues still use private bind mounts, and the normal alert timer remains
disabled after the test.

The tool first verifies the reviewed root-owned policy, matching current
sensor PID file, inactive system rotation job and absence of a host forwarding
checkpoint. It pauses its test timer, emits an unread pre-rotation canary,
backs up archives, runs logrotate, and verifies that the old inode is retained
uncompressed as eve.json.1. A post-rotation real canary must appear in the new
EVE inode before the test timer resumes.

Success requires six distinct checked timer invocations, all eight canary
receipt matches, no source gaps, a final checkpoint on the new inode, and no
pending/dead-letter work. The expected status is
`local-real-alert-rotation-timer-qualified`. The report includes per-invocation
queued/delivered counts and queue state; these are the observed workload,
not a maximum sustainable alert-rate result.

If interrupted after rotation starts but before reopening is observed, cleanup
requests a log reopen only when the original sensor PID/invocation still match.
It preserves the archives and refuses to signal a replaced sensor. The same
--cleanup command above recovers the owned worker override. Inspect errors
before retrying; actual archive backups remain available for administrator
recovery. Tests use private temporary logs and a no-op hook and do not replace
the required root-run result against the sensor.

The 11 December 2026 extended result
passed all eight canaries and six scheduled checks, with 107 unique accepted
events, zero duplicate requests, no gaps and no remaining pending/dead-letter
work. Seventy archives were preserved before the real rotation. Cleanup passed,
and read-only follow-up confirmed both reported inodes and unchanged sensor
identity. The private backup manifest and raw worker data remain operator-held.
