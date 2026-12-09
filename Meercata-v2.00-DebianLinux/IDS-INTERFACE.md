# Capture interface selection

Dev28 adds **Suricata control → IDS → Configure capture interface / detect OS
connection** (1 → 1 → 6). Revision 2 detects the OS-selected connection, compares
it with both capture and health settings, and offers to fix mismatches. Press
Enter or A to use detection; knowing an interface name is not required. The
menu also lists existing Ethernet-compatible interfaces, link state, type and
current selection for manual overrides. Applying changes requires confirmation.
If the detected interface matches both settings, the menu reports that no
changes are needed without rewriting files or restarting the sensor.

The installed fixed helper previews and updates `health.interface` in
`/etc/meercata/meercata.toml` and the single explicit `af-packet` interface in
`/etc/suricata/suricata.yaml`. Comments, unrelated settings and capture tuning
are preserved. Parsing uses PyYAML (`python3-yaml`); OS detection uses `iproute2`.
Install the matching `2.0.0~dev28-3` package before using automatic configuration
from source.
Root or `meercata-operators` sudoers authorization is required; the monitoring
service account receives no interface configuration permission.

## Commands

```text
meercata ids interfaces [--json]
meercata ids configure-interface --auto [--json]
meercata ids configure-interface --auto --apply --plan PREVIEW_SHA256 [--json]
meercata ids configure-interface wlan0 [--json]
meercata ids configure-interface wlan0 --apply --plan PREVIEW_SHA256 [--json]
```

Inventory is unprivileged and read-only. Preview changes no files/services and
creates no transaction. Apply requires the exact reviewed digest; the menu
performs this workflow with default-no confirmation. File, target interface
identity/link state or service state changes require a fresh preview. Units,
executables and destination paths are derived from fixed configuration; callers
cannot supply them. Re-selecting an unchanged interface does not restart capture.

## What connection detection means

The kernel resolves fixed IPv4/IPv6 Internet destinations using the caller's
UID routing policy. These are local route queries, not network probes. The
winning FIB entry is inspected for multiple paths. One available address family
can supply the connection; two available families must agree on its interface.
The result must name an existing, up, Ethernet-compatible capture interface.
Conflicting families, multipath, unsupported tunnels and unreliable/missing
routes require an explicit selection. Policy routing can send other
destinations through different connections; detection does not describe every
possible application flow or establish Internet reachability.

The root helper independently detects the connection for automatic requests.
It binds detection to the reviewed preview and rechecks it around validation,
configuration replacement and restart. An OS connection change during that
operation refuses stale application or rolls back owned changes. Detection runs
when requested; this feature does not install a background connection-following
daemon or silently retarget an already running sensor later.

## Applying and recovering

Revision 3 fixes backup reads beneath the package's root-owned sticky
`/var/lib/meercata` directory (mode 1770). That parent is intentionally writable
by operators; sticky semantics protect its root-owned private child. The
exception applies only to fixed IDS transaction backup reads. Private
descendants must remain root-owned mode 0700, and configuration parents retain
their strict ownership/write checks. Do not change the packaged directory
permissions to work around the revision-2 refusal.

Both automatic and explicit menu selections now skip application when capture
and health already match the chosen interface. A matching manual selection no
longer asks for confirmation or creates an unnecessary configuration transaction.

Before writing active configuration, the helper saves originals and candidates
in a root-private IDS transaction directory and runs strict `suricata -T`
validation. An active sensor stops before replacement, then starts and is checked
through its Unix socket for exclusive AF_PACKET capture on the selected
interface. A stopped sensor stays stopped. A running switch requires the
target link to be up. Ownership, modes and extended attributes (including read
ACLs) are preserved; symlinks, hardlinks and unsafe parents/files are refused.

Both files participate in one durable transaction using the existing shared
controller lock, root-private IDS journal and audit. Per-file replacement is
atomic; the journal covers interruption between replacements. Failed owned
changes roll back both files and the prior running/stopped state. External
edits, changed boot/runtime identity and unsealed service commands refuse
automatic rollback. Inspect the failure and restore the recorded prior state
as an administrator where required, then use `ids transactions`, `ids show UUID`
and `ids recover UUID`. Incomplete configuration transactions also block
further managed IDS lifecycle operations. Backups remain private for recovery.

The selector supports one explicit AF_PACKET interface plus an optional
`default` entry. Multiple explicit capture interfaces, YAML includes,
anchors/aliases, explicit tags, duplicate/merged mappings and inline copy/IPS
settings require administrator configuration. It never changes rules, firewall
policy, network addresses/routes, interface link state or boot enablement.

The fixed configured service can be `suricata.service` or
`meercata-suricata-ids.service`. The distribution path supports the Kali setup
used in the manual test when its running process uses YAML-selected
`--af-packet` capture. Managed-unit restart retains the Debian 13 x86-64 gate.
Public IPS and live rule promotion remain gated.

Alert-delivery checkpoints bind to their original interface. If one already
exists, the preview reports that switching requires an explicit
`alert-delivery resync --acknowledge-gap`. Review outstanding source data first:
resync acknowledges skipped source data. The selector preserves checkpoints,
queued events, receipts and credentials and does not silently resync them.
The menu clears its previous health snapshot after an apply request.

Regression covers stopped/running/idempotent selection, strict validation and
restart failures, partial replacement, metadata preservation, stale previews,
unsupported inputs, cancellation, lock contention, foreign edits/runtime changes
and recovery at every durable transaction boundary. Installed physical
Wi-Fi/Ethernet switching remains a separate hardware check. Historical dev27
VM evidence continues to describe its original immutable package.

`tools/qualify_ids_interface_namespace.py` additionally exercises production
paths and actual root ownership/modes inside a disposable user namespace and
chroot. Production guards stay enabled, including the sticky-parent boundary
and negative permission/scope cases. Its service backend is simulated; it does
not control host services or establish installed hardware-switch capacity.
