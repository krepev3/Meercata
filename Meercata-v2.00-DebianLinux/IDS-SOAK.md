# Passive IDS health/capture soak

On 12 December 2026, the operator
accepted the 14-hour-13-minute Kali run as the local stability baseline
and skipped the planned 24-hour rerun. Subsequent
real-alert/timer verification after a manual sensor restart passed.
Automatic capture recovery after Wi-Fi loss remains unresolved.
The original observer result and exact sampled duration remain preserved.

The following optional procedure describes the original 24-hour observation
for future use. It samples once a minute and records capture
counter deltas, CPU/RAM peaks and service identity. A small 16-byte ICMP payload
is sent to the unique IPv4 default gateway every ten seconds, giving quiet
periods known traffic without large downloads.

The gateway must answer a preflight echo. The heartbeat has both a packet-count
bound and a deadline and is stopped when the observer finishes or is interrupted.
The sensor, controller configuration, alert timer and firewall are not changed.
This is a passive health/capture soak; it does not run the temporary HTTPS
collector or establish long-duration forwarding/human notification delivery.

If a future 24-hour observation is selected, start a temporary background
service from the project directory in the root terminal:

```bash
systemd-run --unit=meercata-ids-soak --collect \
  --property=Type=exec --property=RuntimeMaxSec=25h \
  --property=KillMode=control-group --property=TimeoutStopSec=30s \
  /usr/bin/systemd-inhibit --what=sleep --mode=block \
  --why='Meercata 24-hour IDS health soak' \
  /usr/bin/python3 "$PWD/tools/observe_ids_soak.py" --hours 24 --interval 60
```

Keep the laptop and router/access point powered, the laptop lid open and the
selected Wi-Fi connection steady.
The terminal can close after launch. The inhibitor is temporary and ends with
the service; the unit has a secondary 25-hour runtime limit and is unloaded
after it exits. Inspect startup and progress with:

```bash
journalctl -u meercata-ids-soak -f
```

Ctrl+C exits this log viewer while the background observation continues.
Normal laptop use supplies additional background traffic. Avoid changing the
installed sensor/controller settings or build during the observation.

The observer prints its private /var/tmp report path at startup and progress
after every sample. The running report is atomically updated each minute.
The full health JSONL, bounded heartbeat output and observer source copy are
retained beside it. The raw health log has a 64-MiB bound, and overly dense
sampling is refused before wasting the requested window.

At completion, read the printed report path with `cat /var/tmp/meercata-ids-soak-…/report.json`,
using the actual directory printed at startup. The same final JSON is written
to the service journal. To end the test early, use
`systemctl stop meercata-ids-soak`; this records an incomplete result and stops
the observer and its heartbeat. The report directory remains available.

Successful 24-hour completion has status `ids-health-soak-passed`. It requires
valid health samples through the actual deadline, all sampled health healthy,
consistent advancing counters, no newly observed capture drops, finite resource
measurements, and unchanged sensor PID/invocation/restart count. Boot identity,
package versions, package-manifest digest and controller/YAML/rule/rotation
policy hashes are checked hourly and at the end. The nominal sample count is
1,441 at a 60-second interval.

The Linux suspend-aware clock and a declared maximum sampling gap prevent a
suspended or interrupted run from counting as an awake soak. Interruptions,
suspend or insufficient duration are incomplete results. Health failures,
counter resets, new capture drops or identity/configuration changes fail the
clean-soak profile and stop the observer's heartbeat. Suricata keeps its ordinary
service state; the observer never stops or restarts it.

For a shorter operator trial, replace --hours 24 with --hours 1. Its success
status is `ids-health-soak-trial-passed` and does not close the 24-hour gate.
On early exit, preserve the report and logs before retrying; each run creates
a new private directory. A continuous 24-hour result requires a fresh full
window after an interruption; partial runs cannot be added together.

The first Kali attempt
ran on 11 December from 08:25 to 22:38 MYT and stopped after an early heartbeat
exit. The operator confirms a temporary router/switch power-off; NetworkManager
records wlan0 disconnecting at 22:37 and failing with SSID-not-found. All 853
health samples before that outage were healthy, covering 14 hours 12 minutes,
with zero new capture drops and unchanged sensor identity/restart count.
The operator accepted the run as the current local stability baseline and
skipped the 24-hour rerun. The observer and its checks remain unchanged.
Any optional future run keeps the earlier private report directory.

This uses periodic measurements and can miss transient conditions between
samples. It is not a maximum-capacity result, independent packet-loss oracle,
complete detection-coverage proof, or production alert-destination check.
Long-duration forwarding/retention/outage, real notifications and release
operations remain separate work.
