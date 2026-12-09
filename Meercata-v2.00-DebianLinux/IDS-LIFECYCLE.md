# Controlled passive IDS lifecycle

Dev28 also adds a confirmed capture-interface selector and coordinated
configuration transaction. See [capture interface selection](IDS-INTERFACE.md).
It supports the fixed distribution-service AF_PACKET configuration path while
retaining the managed-unit startup gate described below.

Dev26 exposes `meercata ids start`, `stop`, and `status` for the fixed
`meercata-suricata-ids.service`. It supports Debian 13 x86-64 and Suricata
8.0.x AF_PACKET capture. Public IPS activation and live rule promotion remain
gated. Capacity, deployment notifications, soak and release controls remain
separate production requirements.

## Configure once as an administrator

Install the native package and its normal dependencies. In the root-controlled
`/etc/meercata/meercata.toml`, select:

```toml
schema_version = 1
[health]
mode = "ids"
interface = "YOUR_SENSOR_INTERFACE"
service_unit = "meercata-suricata-ids.service"
```

Configure `/etc/suricata/suricata.yaml` with approved active rules at
`/var/lib/suricata/rules/suricata.rules`, EVE alerts/statistics in
`/var/log/suricata/eve.json`, and the standard Unix socket at
`/run/suricata/suricata-command.socket`. Managed IDS fixes the socket and capture
arguments. Configuration, rules, installed code and their parents must be
root-owned and not writable by group or others; symlinks are refused.

Give the `meercata` service account read access to controller configuration and
EVE. A root-owned `root:meercata` mode-2750 sensor-log directory makes newly
created logs inherit that group, with the service's mode-0027 umask. Existing
EVE can be root:meercata mode 0640. The service account must have no write access.
The engine refuses writable/symlinked log directories and linked or writable EVE
files before starting. Grant the operator group read-only ACLs to configuration
and sensor logs when those files are restricted to the monitoring group.
Membership in `meercata-operators` authorizes the fixed IDS helper actions;
the dedicated `meercata` account receives no lifecycle authorization.

Older configurations without `service_unit` continue to inspect the distribution
`suricata.service`. Their health behavior is preserved. Migrate configuration
explicitly before using managed IDS. Stop any distribution/private IPS service
first. An existing `inet meercata` table or another Suricata process prevents IDS
startup; the IDS commands never remove firewall rules or stop other services.

## Commands and terminal menu

```text
meercata ids status [--json]
meercata ids start [--json]
meercata ids stop [--json]
meercata ids transactions [--json]
meercata ids show TRANSACTION_ID [--json]
meercata ids recover TRANSACTION_ID [--json]
```

The terminal menu exposes these under **1 → 1 (IDS)**. Start, stop and recovery
require default-no menu confirmation. Scriptable commands are explicit requests
and do not prompt. They return exit 3 on refusal/failure. Status requires no
elevation and creates no state. Transaction inspection is available to the
operator group through the same restricted helper, with the latest twenty
transactions shown by the list action.

Start and stop change current service state; they do not enable or disable
boot startup. Installation enables and starts no service. Boot enablement is a
separate administrator action. The dedicated unit enforces notification
readiness, restart limits/timeouts, and fixed AF_PACKET execution. Its packaged
unit must be intact, without local overrides or pending daemon reload.

## Transactions, rollback and recovery

The unprivileged client invokes only `ids.start`, `ids.stop`, `ids.transactions`,
or `ids.show`/`ids.recover` with a canonical UUID. No unit, executable,
path, environment or shell text is accepted by the privileged API. Separate
dev28 interface operations accept only a validated existing interface name
and, for apply, the reviewed preview digest. The root
helper derives configuration, verifies installed payload integrity, and executes
the existing transaction engine. Authoritative IDS state and command receipts
live under root-private `/var/lib/meercata/privileged/ids`; audit shares the
root-private privileged audit log. IDS state is separate from operator-writable
RuleOps transaction state. The shared controller lock serializes mutations.

Start snapshots files and runtime identity, rejects conflicting services/hooks,
validates the Suricata build and rules, starts the dedicated unit, and requires
healthy checks under the unprivileged `meercata` identity before committing.
Stop can quiesce the dedicated unit even if active YAML/rules are missing or
broken; it does not execute those files. Repeating a successful start/stop is
idempotent. Audit and state must be writable before any mutation.

Failures restore the prior running/stopped state only when the receipt and
current runtime identity prove the operation still owns that change. Changed
configuration, a different runtime invocation, an unsealed command outcome or
a changed boot can leave `RECOVERY_FAILED`; no unrelated state is overwritten.
New lifecycle requests are blocked while a transaction is incomplete or needs
recovery. Inspect `ids transactions`/`ids show`, then request `ids recover UUID`.

If the helper was killed between command execution and sealing its result,
automatic recovery refuses an ambiguous state change. Restore the recorded
prior service state manually as an administrator, then retry `ids recover`.
A retry of `RECOVERY_FAILED` is explicit and audited. Recovery accepts a state
already restored without further service mutation. Configuration, rules, logs,
firewall state and boot enablement are never rewritten as rollback actions.

Package removal disables/stops the managed IDS service before removing its
launcher and preserves IDS transactions, receipts, audit, configuration and logs.
