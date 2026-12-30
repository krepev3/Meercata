# Passive IDS capture recovery after a network interruption

The development pilot used dev29 revision 2 with recovery enabled.
The 18 December physical Wi-Fi pilot
passed: an observed interruption and persistent capture loss caused one
verified automatic recovery. Capture and decoder counters advanced with zero
drops afterward, and no operator review remained pending. The separate
installed VM gate
also passed. The
19 December real-alert/timer check
passed after a later verified automatic recovery: three canaries, two stock
timer firings and 36 unique accepted events, with zero duplicates, pending work,
dead letters or gaps. Cleanup preserved the sensor and original alert data.
Real external collector and human notification routing remain open.

The 19 December read-only follow-up
found three later verified recovery journal records. These were not controlled
interruptions and do not establish their network cause or a new soak result.
The subsequent delivery test preserved the recovered process identity.
The accepted local package remains the immutable dev29-2 artifact; these
documentation and repository-tool updates do not replace its installed files.

The post-outage test
found growing capture drops while the distribution Suricata service remained
active. Restarting the passive sensor restored healthy capture; the
subsequent detection and timer delivery check passed.
The present Restart=on-failure policy cannot correct a running process with
degraded capture.

The accepted 14-hour-13-minute stability baseline stands. The operator has
skipped the planned 24-hour rerun.

## Recovery behavior

1. Opt in explicitly as an administrator. Initially cover the current fixed
   distribution-service passive IDS and its configured capture interface.
   Keep public IPS activation and live rule promotion gated.
2. Observe a disconnect/reconnect episode on that interface. Wait for stable
   connectivity and a startup grace period before collecting counter samples.
   Do not restart repeatedly while the interface is down.
3. Require persistent post-reconnection capture degradation across fresh
   interval samples. A stale lifetime loss percentage, unrelated health failure
   or a healthy capture path must not trigger a restart.
4. Acquire the existing controller mutation lock, verify passive capture and
   the expected service invocation, and preserve the failing counters and
   reason before a fixed-service try-restart. An intentionally stopped sensor
   must stay stopped. Refuse conflicting IPS or controller operations.
5. Bound retries per interruption and per time window, with persistent audit
   state and a cooldown. Surface recovery failure without an endless restart
   cycle.
6. Verify the new service identity, socket availability after startup, fresh
   EVE, packet progress and new drop deltas. Treat counters from a restarted
   process as a new epoch rather than comparing them to old process totals.

The timer runs a root-only check roughly every five seconds. It observes Linux
carrier-change counters, so a short transition between checks can still open a
recovery episode. It waits 15 seconds for stable link and applies a 20-second
startup grace period. Recovery requires three consecutive interval samples,
each at least five seconds apart, with at least ten packets and at least 5%
new kernel drops. A sample gap over 30 seconds resets the evidence.

An episode expires after five minutes. Only one attempt is made per episode,
with a five-minute cooldown and at most two attempts per hour. Attempts survive
guard restarts. A pending or uncertain restart never retries automatically,
including after reboot. The clock and counter epochs are checked separately.

The initial implementation supports only passive AF_PACKET on the configured
interface of the fixed distribution unit, suricata.service. Managed IDS and IPS
are refused. The guard takes the controller mutation lock, rejects unfinished
authoritative transactions and conflicting listeners/firewall state, and
verifies the installed payload and expected unit before a fixed try-restart.

## Verification after a restart

Dev35 keeps the normal 90-second verification period. A cumulative TCP
reassembly gap warning may take longer to clear, even when the restarted
sensor is capturing with zero drops. The guard can extend observation once,
for at most 120 more seconds, when this is the only required warning and
both capture and decoder counters are advancing within the last 30 seconds.
The new sensor must have zero capture drops. The guard holds the controller
lock during verification. The systemd job timeout is 420 seconds to allow
for preflight, the restart and up to 210 seconds of verification.

Success still requires two consecutive healthy reports with both counters
advancing and zero drops. The guard rechecks the service identity, interface
index, carrier changes and configuration before accepting recovery. A new
drop, stalled counters, a different fault or a changed link during the
extension requires operator review. Persistent warnings time out. The
verification record includes `stream_gap_grace_used`. The extension
does not authorize another restart or clear a pending review.

## Administrator controls

Package installation enables and starts no guard. The separate opt-in file is
/etc/meercata/ids-network-recovery.toml, controlled by root and containing only:

    schema_version = 1
    enabled = false

The packaged example is /usr/share/meercata/ids-network-recovery.example.toml.
Only after the installed qualification gate passes, create/review that file
as root, change enabled to true, and explicitly enable/start
meercata-ids-network-recovery.timer. Healthy capture should be established
before the first activation; an earlier, unobserved outage does not authorize
a restart.

Root status and review commands are:

    /usr/lib/meercata/bin/meercata-ids-network-recovery status
    /usr/lib/meercata/bin/meercata-ids-network-recovery acknowledge

Acknowledge only after inspecting the sensor and the pending receipt. It clears
the observation baseline and pending-review flag, preserves restart budgets and
does not change sensor state. Root-private state and per-attempt receipts live
under /var/lib/meercata/privileged/network-recovery; audit events use the existing
privileged audit log. Failing counters are preserved before any service action.
Private-state ancestry permits root-owned sticky shared directories, while
requiring root ownership of every component and non-writable state files.

Revision 5 records a bounded final health observation in failed capture
verification receipts: required unhealthy checks, packet/drop sample, decoder
count and expected/observed process identity. A generic verification timeout
alone does not establish which check failed; EVE can show progressing capture
while another health check blocks acceptance. The strict healthy/advancing/
zero-drop gate, pending-review requirement and restart limits remain unchanged.

Configuration and code retain strict non-writable ancestry checks.
The guard refuses a full audit log until an administrator performs retention.

Disable the timer and stop its service to suspend automatic recovery. If
interrupted during a restart, inspect the pending receipt before acknowledging
it. Upgrades stop the guard before replacing its code and preserve timer
enablement, but do not restart it automatically. Before downgrading to a release
without this guard, disable its timer. Removal stops/disables the guard and
preserves configuration, state and audit data.

## Qualification

- Test the decision logic, startup grace, healthy/no-op behavior, stopped
  service, conflicting operations, stale identity and restart limits using
  fixtures.
- Test the installed integration with an isolated interface before disturbing
  the laptop's live Wi-Fi.
- Perform a controlled real Wi-Fi interruption after the candidate is ready,
  then verify capture and real alert/timer delivery without a manual restart.

The repository-only private-namespace gate is:

    python3 tools/qualify_ids_network_recovery_namespace.py

It uses a mapped-user namespace and a separate native Suricata child with a
private veth peer. Persistent loss counters are fault-injected; the packet
engine, command socket, interface down/up, restart, receipts, post-restart
progress and HTTP canaries are exercised directly. This supplements fixture
tests without claiming a reproduction of the engine/driver bug or installed
systemd behavior. Production startup/link grace periods are shortened in that
bounded fixture. Its output remains under a unique private /var/tmp directory.

The installed-system gate runs only in a marked disposable Debian 13 KVM
guest, using tools/qualify_ids_network_recovery_vm.py. It refuses Kali and
unmarked/non-VM systems before any service mutation. A private veth and
bounded CPU cgroup pressure generate real kernel loss. The packaged root
adapter and systemd sandbox must recover the sensor, verify healthy packet
progress and observe a real HTTP canary. A stopped-sensor check and cleanup
finish the gate. This does not interrupt physical Wi-Fi or establish an
upstream engine fix.

The exact Suricata/driver cause of the observed post-reconnection loss remains
unproven. Suricata already has interface-reopen logic in its
[8.0.7 AF_PACKET source](https://github.com/OISF/suricata/blob/suricata-8.0.7/src/source-af-packet.c).
The controller recovery guard supplements that behavior; it is not evidence of
an upstream engine fix.
