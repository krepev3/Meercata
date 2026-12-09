# Installed monitoring and retention VM qualification

Dev25 adds a two-stage, Python-only qualification of the installed producer,
freshness watchdog, HTTPS delivery worker, delivery-health watchdog, and
logrotate policy under real systemd PID 1. Run it only in a disposable Debian
13 x86-64 QEMU/KVM guest. It deliberately stops Suricata, pauses monitoring,
rotates qualification logs, and fills a 64 KiB tmpfs mounted over the guest
monitor log directory. It is not an operator recovery command.

## Preconditions

- Verify the official Debian genericcloud image before boot. The dev25 gate is
  pinned to build `20261116-2664` and SHA-512
  `37cb32b320820417eb04b335afcf489bfb4cecce4a957190d09cb2bffbe02b56a1cadd62d78c6ead92aa7839d5ea65e4260f994bbb4b54490df59fdf11ee1d97`.
- Install `meercata` version `2.0.0~dev25-1`, its declared dependencies, and
  OpenSSL. Retain the exact installed versions in the resulting report.
- Configure an ordinary healthy IDS with a real Suricata notification service,
  active rules, readable EVE statistics, the privileged read-only socket helper,
  and continuous synthetic traffic. No production traffic or credentials.
- Use a controller configuration without a delivery table, empty monitor state
  and logs, and all five monitor/legacy-health timers disabled. The gate refuses
  to replace existing delivery configuration, qualification credentials, or an
  existing qualification workspace.
- Both stages independently require root, Debian 13, systemd PID 1, QEMU/KVM,
  the pinned image hash, and the exact confirmation phrase below. The caller
  supplies the image identity after independently hashing the downloaded image;
  the in-guest guard cannot attest to the host's original image download.

## Prepare, reboot, verify

```text
/usr/lib/meercata/bin/meercata-monitor-systemd-vm-qualifier prepare \
  --confirmation 'QUALIFY DISPOSABLE MEERCATA DEBIAN 13 MONITOR SYSTEMD VM' \
  --image-sha512 APPROVED_SHA512
```

The prepare phase exercises the stock installed services and timers without
changing their schedules. JSON observations are read from the current boot and
the exact service invocation. Manual probes restart only the fixed oneshots
and reset their start accounting between probes; timer-only verification uses
the stock schedules and settings. It checks the service identity and privilege
policy, root-owned service-readable credentials, denied access to privileged
state, real verified HTTPS, token retirement/rotation, real elapsed producer
staleness and recovery, fourteen forced log rotations with twelve retained
generations, installed writers after rotation, bounded ENOSPC with unchanged
durable state, process restart deduplication, CA distrust/rotation, and pending
outage retry state.

A create-only root-owned mode-0600 marker records package identities, the boot
ID, completed checks, durable sequence, and protected-file hashes below
`/var/lib/meercata/qualification/monitor-systemd-v1`. Temporary delivery
configuration and credentials remain only for the reboot test. Save the
`reboot-required` report, then reboot the disposable guest normally.

```text
/usr/lib/meercata/bin/meercata-monitor-systemd-vm-qualifier verify \
  --confirmation 'QUALIFY DISPOSABLE MEERCATA DEBIAN 13 MONITOR SYSTEMD VM' \
  --image-sha512 APPROVED_SHA512
```

Verification rejects an unchanged boot ID, changed packages, or changed
protected files. All four stock timers must fire in the new boot, their
services must succeed, the ordinary durable outbox must drain, and monitoring
must preserve its sequence. The test then disables/stops its timers, restores
the original configuration, removes generated token/CA files and private keys,
recovers Suricata, and compares protected hashes. It preserves monitor data.
A failed guarded run attempts the same bounded cleanup.

The successful final report uses `monitor-systemd-vm-qualification-v1` and
contains fifteen ordered checks. Standard output contains one JSON report;
progress goes to standard error. A fresh guest is required for a repeat run.

## Limits

This gate uses a loopback collector, disposable credentials, and synthetic
traffic. Forced rotation establishes generation limits, compression, ownership,
and writer recovery; it does not establish elapsed weekly retention or a
24–72-hour soak. ENOSPC covers the bounded monitor-log filesystem, not whole-root
exhaustion or hardware failure. Production collector/DNS/proxy behavior,
deployment capacity, NIC/multi-queue performance, abrupt power loss, release-key
custody, and public promotion/IPS command gates remain separate requirements.

## Installed IDS alert qualification (revision 3)

`tools/qualify_ids_alerts_vm.py` is a separate repository tool for testing the
immutable `2.0.0~dev25-3` artifact. It does not rerun or replace the fifteen-check
revision-1 monitoring/delivery gate described above. It exercises installed
IDS alert history and live output, then requires a normal guest reboot.

The tool deliberately rotates/truncates the guest sensor log, briefly pauses
Suricata, restarts it, and finally disables/stops it. Run it only in a fresh,
disposable Debian 13 x86-64 QEMU/KVM guest. Both phases require root, systemd
PID 1, the approved image identity, and the exact confirmation phrase below.
The host must independently verify the image digest before booting.

### Fixture and package identity

Use the same official image build `20261116-2664` and SHA-512 listed above.
The executed revision-3 fixture uses two vCPUs, 2 GiB RAM, an 8 GiB disposable
overlay, and QEMU user networking. SSH and the cloud-init seed server bind only
to host loopback. Its working firmware configuration is
`-machine q35,accel=kvm,smm=off -cpu host`; the default firmware configuration
reset before Linux startup on the qualification host.

Install the artifact after verifying SHA-256
`ca10f943dfdf41eec6796817721e71ebbfbcbad601ff25a5085b4cd799d30611`.
Provision all declared dependencies through normal authenticated Debian APT,
with service autostart suppressed during fixture setup. The tested versions are:

```text
meercata          2.0.0~dev25-3
suricata          1:8.0.8-1~bpo13+2
suricata-update   1.3.8-1~bpo13+1
nftables          1.1.3-1
systemd           257.13-1~deb13u1
```

Select both Suricata and Suricata Update explicitly from `trixie-backports`;
the ordinary suite's Suricata Update is below Meercata's required version.
The fixture also needs logrotate, libnftables1, ACL tools, iputils-ping,
python3-yaml for setup, and python3-jsonschema for installed-contract validation.
No dependency checks may be ignored.

Configure ordinary AF_PACKET IDS on the VM's user-network interface, with
gateway `10.0.2.2`. Use a single capture thread, the normal Suricata Unix socket
at `/run/suricata/suricata-command.socket`, and EVE alerts plus total capture
statistics at one-second intervals. Store these four local rules in
`/var/lib/suricata/rules/suricata.rules`:

```text
alert icmp any any -> 10.0.2.2 any (msg:"Meercata IDS rev3 P1"; itype:8; content:"MRC3P1"; priority:1; sid:9902501; rev:1;)
alert icmp any any -> 10.0.2.2 any (msg:"Meercata IDS rev3 P2"; itype:8; content:"MRC3P2"; priority:2; sid:9902502; rev:1;)
alert icmp any any -> 10.0.2.2 any (msg:"Meercata IDS rev3 P3"; itype:8; content:"MRC3P3"; priority:3; sid:9902503; rev:1;)
alert icmp any any -> 10.0.2.2 any (msg:"Meercata IDS rev3 P4"; itype:8; content:"MRC3P4"; priority:4; sid:9902504; rev:1;)
```

Use only `schema_version=1` and `[health]` with IDS mode and the actual interface
in `/etc/meercata/meercata.toml`. Give that file and EVE mode 0640 as
`root:meercata`, with root-owned mode-0750 parent directories. The service account
must be able to read both, while writes remain denied. Leave all Meercata timers
and the private IPS target disabled.

The fixture's Suricata service retains the packaged readiness/supervision
drop-in. A separate guest-only override selects a foreground
`/usr/bin/suricata --af-packet=INTERFACE -c /etc/suricata/suricata.yaml --pidfile
/run/suricata/suricata.pid --init-errors-fatal`, with root identity and a
mode-0755 `RuntimeDirectory=suricata`. Validate with `suricata -T` before
enabling/starting this disposable IDS service.

### Run the two phases

Copy the unchanged repository qualifier to the guest. Run:

```text
sudo python3 qualify_ids_alerts_vm.py prepare \
  --confirmation 'QUALIFY DISPOSABLE MEERCATA DEBIAN 13 IDS ALERT VM' \
  --image-sha512 APPROVED_SHA512
```

Prepare verifies all 164 installed payload files against their root-owned
manifest, generates real ICMP alerts for P1–P4, validates the installed history
schema and cumulative filters, and keeps live JSON readers running across log
rotation, controlled copytruncate, and a sensor restart. A real pseudo-terminal
tests the menu, P1 color, Ctrl+C return, and option 2 → 8. Permission and symlink
refusals must return exit 3. Protected files and the existing monitor inventory
must remain unchanged, and all fifteen IDS health checks must pass.

Prepare creates a root-owned mode-0600 marker and reports `reboot-required`.
Reboot the guest normally, then run the same command with `verify` in place of
`prepare`. Verify requires a changed kernel boot ID, unchanged package/protected
files, readiness, healthy IDS, history, and a newly started live reader receiving
real alerts. Cleanup disables/stops the fixture's Suricata service and confirms
the IPS target is inactive. A complete report has seventeen passing checks and
status `ids-alerts-vm-qualified`. Save stdout as JSON; progress goes to stderr.

The host must then shut down/discard the guest and remove its disposable SSH
key and seed server. This qualification covers synthetic ICMP and four private
rules. It establishes neither full-ruleset capacity nor target NIC behavior,
rapid copytruncate/regrowth, collector notifications, storage endurance, or
the 24–72-hour soak. Public IDS/IPS start/stop and live rule promotion remain gated.

The executed [seventeen-check report](qualification-evidence/ids-alerts-vm-dev25-rev3.json)
and [host validation summary](qualification-evidence/ids-alerts-dev25-rev3-validation-summary.json)
record the revision-3 result, exact artifact, runtime versions, and limitations.
