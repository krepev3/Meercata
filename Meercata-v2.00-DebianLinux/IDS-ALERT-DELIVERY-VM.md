# Installed IDS alert delivery qualification

This repository procedure qualifies the immutable `2.0.0~dev27-2` package under
real Debian 13 systemd supervision. It is separate from the nine-check local
TLS gate and the earlier IDS lifecycle gate. Run it only in a disposable VM:
it changes fixture configuration, generates network traffic, kills a worker,
rotates guest logs, mounts a full tmpfs and requires a normal reboot.

## Fixture and immutable inputs

Use the official Debian genericcloud build `20261116-2664`, independently
verified against the SHA-512 recorded in [the monitoring VM procedure](MONITOR-SYSTEMD-VM.md).
The in-guest guard checks the supplied digest, Debian 13, x86-64, root, systemd
PID 1 and QEMU/KVM. It cannot attest to the image downloaded on the host.

Retain the native package at
`/home/qualifier/meercata_2.0.0~dev27-2_all.deb`. Use the SHA-256 from
`qualification-evidence/deb-build-dev27-rev2.json` as `APPROVED_PACKAGE_SHA256`.
The gate verifies the installed version and every package-manifest file's hash,
ownership and mode. Keep the package and application runtime unchanged.

Install declared dependencies, OpenSSL, ACL tools, `iputils-ping` and the
qualification transport account. Create an ordinary operator named `idsoperator`
in `meercata-operators`, with no unrestricted sudo. Configure a healthy managed
IDS on the QEMU NAT interface with service-user read access to TOML/EVE, standard
socket/log paths and continuous harmless traffic to the guest's `10.0.2.2`
gateway. Provide four local ICMP echo-request rules with content `MRC27P1`
through `MRC27P4`, priorities 1 through 4 and SIDs 9902701 through 9902704.
No production traffic, credentials or external collector is used.

Start with no delivery tables, alert checkpoint or monitor data. The managed IDS
and alert timer must be disabled; the fixture's continuous traffic unit is
`meercata-qualification-traffic.service`. Keep root-controlled TOML readable by
the service identity. The gate refuses an existing root qualification workspace
or collector fixture unit. Copy these repository tools into `/home/qualifier`:

```text
tools/qualify_ids_alert_delivery_vm.py
tools/qualify_ids_alerts_vm.py
```

The second tool supplies only the platform guard and fixed log-reopen request.
Neither tool is part of the application package. The root-only test collector
listens on guest loopback port 18443. It persists accepted IDs before replying,
simulates acknowledgement loss and reuses that state after restart/reboot.
Its root fixture service is separate from the unprivileged product worker.

## Prepare, reboot and verify

```text
sudo python3 /home/qualifier/qualify_ids_alert_delivery_vm.py prepare \
  --confirmation 'QUALIFY DISPOSABLE MEERCATA DEBIAN 13 IDS ALERT DELIVERY VM' \
  --image-sha512 APPROVED_IMAGE_SHA512 \
  --package-sha256 APPROVED_PACKAGE_SHA256
```

Save standard output as the prepare JSON report. Progress goes to standard error.
The sixteen-check prepare phase covers:

- package/platform identity and service/credential/privilege isolation;
- the stock sandboxed worker, real P1–P4 detection with P1/P2-only HTTPS delivery,
  persistent checkpoints and no replay of an unchanged source;
- acknowledgement loss with collector deduplication, real worker SIGKILL while
  awaiting an acknowledgement, durable outage backoff and recovery;
- retired tokens, preserved dead letters, explicit retry with the original ID,
  untrusted CA refusal and CA rereading;
- real EVE rename/create rotation with sensor socket log reopening;
- fourteen forced receipt rotations with twelve retained generations, compression,
  private ownership and successful subsequent writes;
- ENOSPC in a guest-only 64 KiB alert-log tmpfs with pending data preserved and
  recovery after unmount;
- two stock timer-only invocations and same-boot stop/re-enable delivery and unchanged protected files/monitor state.

Fixture administration resets oneshot start accounting between independent fault
probes. The product does not do this. Timer-only sections have no manual worker
start after their observation boundary. Journal evidence is tied to the service
UID and systemd invocation ID.

At `reboot-required`, an ordinary alert remains queued during an outage. The
fixture administrator enables the existing stock alert timer, managed sensor,
collector and harmless traffic service. The root-private marker binds pending
IDs, source identity/sequence, package and tool digests, protected hashes and the
old boot ID. Reboot the guest normally, then run:

```text
sudo python3 /home/qualifier/qualify_ids_alert_delivery_vm.py verify \
  --confirmation 'QUALIFY DISPOSABLE MEERCATA DEBIAN 13 IDS ALERT DELIVERY VM' \
  --image-sha512 APPROVED_IMAGE_SHA512 \
  --package-sha256 APPROVED_PACKAGE_SHA256
```

The final report contains eighteen ordered checks. Verification independently
rechecks platform/package identity and requires a changed boot ID. Before any
manual product service start, it observes automatic sensor/collector startup and
the stock activation-relative one-minute timer delivering every pending ID. It verifies the source
identity and sequence, then disables/stops fixture/product units, restores the
original configuration and removes temporary installed credentials, collector
credential state and generated private keys. Alert records and receipts remain
for review. On any failed run, stop the guest services and discard the VM; do not
reuse qualification state as production state.

## Evidence and limits

The installed report is `qualification-evidence/ids-alert-delivery-vm-dev27-rev2.json`.
Its companion validation summary records regression results, exact package and
tool hashes, setup corrections, host cleanup and remaining acceptance gates.
The host uses a disposable overlay; SSH and seed HTTP bind only to host loopback.
No host sensor service, firewall or installed application is changed.

This is four synthetic rules and a collector inside the same VM. It establishes
installed scheduling, permissions and bounded failure/reboot recovery. Forced
rotation proves generation limits, not elapsed retention. Scoped ENOSPC is not
whole-root disk exhaustion or abrupt power loss. Actual external collector
authorization/notification routing, full-ruleset hardware/load, sustained storage
pressure, 24–72-hour soak and release operations remain separate gates. Public
IPS activation and live rule promotion remain gated.
