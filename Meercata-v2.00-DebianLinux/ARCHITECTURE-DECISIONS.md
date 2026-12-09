# Meercata v2.00 Architecture Decisions

## Status

This document is the Phase 0 architecture baseline for Phase 1 implementation. The decisions are accepted for development; passing the later production qualification gates is still required before deployment.

The baseline was recorded on 2026-08-10 against this development host:

- Kali GNU/Linux 2026.3 on amd64;
- systemd 260;
- Suricata 8.0.6 with NFQUEUE, AF_PACKET, Unix socket, and systemd support;
- nftables 1.1.6;
- Python 3.13.14.

Kali is a development and compatibility environment, not the initial production deployment target.

## AD-001 — Supported platform

The initial production target is Debian 13 on amd64 with systemd. Python 3.11 or newer is required. The controller may be developed and tested on compatible Debian-family systems, but each additional production distribution requires its own installation, integration, reboot, upgrade, and rollback qualification results.

Reason: one narrow production target makes service supervision, filesystem permissions, package behavior, and failure testing reproducible.

Reconsider when: Debian 13 qualification is complete and another distribution has an identified operator and test environment.

## AD-002 — Supported Suricata version

The initial supported line is Suricata 8.0.x, with 8.0.6 as the development baseline. Meercata must check the installed version and required build features before a mutating operation. A new Suricata minor or major line is unsupported until configuration validation, socket, rule reload, EVE schema, NFQUEUE, PCAP regression, and recovery tests pass.

Required build capabilities are:

- detection support;
- AF_PACKET for passive IDS;
- NFQUEUE for inline IPS;
- Unix socket support for controlled runtime operations;
- systemd notification support for supervised production operation.

## AD-003 — Firewall scope

Production IPS uses nftables only. Legacy iptables and ip6tables behavior remains part of the v1 compatibility reference but will not be migrated into the first v2 production implementation.

Meercata may create, inspect, replace, and delete only objects in its own nftables table. It must never flush a ruleset or infer ownership from rule position alone. Owned objects must include stable names and transaction metadata.

## AD-004 — Deployment topology and fail policy

Qualification proceeds in this order:

1. passive IDS on a dedicated sensor interface;
2. fail-open NFQUEUE IPS on a single Linux gateway;
3. fail-closed IPS only after an external HA or bypass design is documented, tested, and explicitly approved.

Fail-closed operation is outside the initial release scope. Queue bypass, listener loss, queue saturation, controller failure, Suricata failure, boot failure, and rollback failure must each have an explicit test before the IPS pilot.

## AD-005 — Audit destinations

Controller events are written to both:

- journald for operational visibility and central collection;
- root-owned JSON Lines files under `/var/log/meercata/` for structured transaction history.

Every event includes a schema version, transaction ID when applicable, UTC timestamp, actor identity, operation, redacted arguments, result, and error classification. Audit failure blocks mutations unless the operation is an explicitly documented emergency recovery action. Threat evidence remains separate from controller audit data.

## AD-006 — Operator authorization

Read-only health commands may run unprivileged through group-readable state and narrowly scoped system interfaces. Mutations use a fixed privileged helper invoked through explicit sudoers rules. The helper accepts typed operations and canonical paths, not arbitrary commands or shell text.

A service API and polkit integration are deferred until the local CLI and privilege boundary pass security and failure-injection testing.

## AD-007 — Configuration and schema policy

Meercata controller configuration uses TOML at `/etc/meercata/meercata.toml`. Every file contains an integer `schema_version`. Unknown keys, invalid types, unsafe paths, and unsupported schema versions are rejected.

Suricata configuration remains YAML and is handled as a separately staged artefact. Controller code must not implement a general-purpose YAML rewrite when a purpose-specific validated change is sufficient.

Schema migrations are explicit, versioned, reversible where practical, and never performed implicitly during service startup.

## AD-008 — Health metrics and alert integration

The canonical health result is a versioned JSON document exposed by `meercata health --json`. Human-readable and watch output are projections of the same model.

Initial external integration uses journald plus an atomic Prometheus textfile export. A network-listening metrics service is out of scope until authentication and exposure policy are defined.

Default thresholds are shipped as documented conservative values, but production thresholds must be recorded from a passive IDS baseline and then approved before inline IPS. Missing data is reported as unknown, never silently healthy.

## AD-009 — Rule source and promotion policy

The first supported external source is Emerging Threats Open through `suricata-update`. Source URLs and identifiers are allowlisted in root-owned configuration.

Updates are staged daily but promoted manually in the initial release. Promotion requires source/version metadata, hashes, strict validation, rule-count and ruleset-diff review, PCAP regression results, a last-known-good snapshot, controlled reload, and post-reload health verification.

Automatic promotion is deferred until operational history demonstrates reliable validation and rollback.

## AD-010 — Retention, privacy, and integrity

Controller audit records and transaction manifests are retained for at least 365 days. Configuration and rule snapshots use a count-and-age policy with a minimum of 10 successful versions and 30 days. Retention cleanup is audited and must not remove the active or last-known-good version.

EVE threat evidence defaults to 30 days of local retention. Packet payload capture, remote export, and longer retention are disabled unless an operator documents purpose, access controls, storage capacity, and applicable privacy requirements.

Manifests store cryptographic hashes for staged and activated artefacts. Secrets and packet payloads must never be included in controller audit records.

## AD-011 — Operator interface and implementation language

Meercata v2.00 is a CLI-only application. It will not include a desktop GUI, web GUI, or network-listening control API in the initial production scope.

2026-11-08 clarification: an interactive terminal menu is part of the local CLI
scope. It delegates to the same command/service boundary, retains release gates,
and does not introduce direct service/firewall/configuration mutations. Existing
scriptable commands remain available. Missing installation/configuration must
not prevent browsing the menu. This presentation addition preserves AD-011's
Python and privilege boundaries; full v1 feature migration remains separate.

The control plane is implemented in Python. Introducing or integrating another programming language requires explicit operator approval before implementation, along with a documented security, packaging, maintenance, and rollback impact assessment.

## AD-012 — Controlled IDS service and trusted lifecycle state (2026-12-08)

Dev26 introduces `meercata-suricata-ids.service` with a fixed AF_PACKET launcher.
An optional, mode-allowlisted `health.service_unit` selects it explicitly; omitted
values preserve the earlier distribution-service IDS and private-engine IPS
health behavior. No service name is accepted by the privileged IDS API.

IDS start/stop and recovery execute the existing transaction engine inside the
fixed privileged helper. Their authoritative store and command receipts are
root-private, separate from operator-writable RuleOps state. The caller is
derived from sudo identity, and the shared controller lock coordinates mutations.
A sticky runtime directory and root-owned group-writable lock prevent another
operator from replacing that lock. Only `meercata-operators` can request IDS
actions; the monitoring identity retains read-only health access.

This adds a separate ownership boundary for controlled IDS without taking over
the distribution service. It requires intact packaged units, explicit migration
of configuration, strict validation/readiness, and service-user health before
commit. Recovery refuses runtime/configuration drift and ambiguous command
outcomes. Installation enables nothing; start/stop do not change boot enablement.

Acceptance requires unit/failure/recovery tests and installed Debian 13 operator
qualification. Production traffic, capacity, notifications, soak and release
controls remain separate gates. An approved rollback stops/disables the managed
IDS unit and preserves root-private state, audit, configuration and logs.

## AD-013 — Detection delivery has its own cursor and queue (2026-12-08)

Reuse the verified-HTTPS connector and bounded outbox implementation for IDS
detections while separating its service-owned state, locks and receipts from
health transitions. Persist enqueue intent before cursor advancement and retain
event identity across recovery. Collector idempotency handles acknowledgement
loss; identical signatures from different source records remain distinct events.

Export bounded alert/network metadata, excluding packet payload and application
objects. Require rename/create retention of the previous EVE inode; visible gaps
require explicit acknowledged resync rather than silent skipping. Retry of a
dead letter is an explicit durable receipt, preserving the original event ID.

Existing health delivery configuration is shared. The new timer is opt-in, runs
without privileges and is stopped on package removal; data is preserved. Local
TLS/failure tests validate the mechanism. Production collector authorization,
operator notification routing, installed scheduling and capacity/soak remain
deployment gates. Disabling the alert timer rolls back scheduled forwarding
without affecting IDS capture or health monitoring.

## AD-014 — Explicit capture-interface configuration (2026-12-09)

Offer a confirmed selector for interfaces actually present on the machine.
Automatic route-following is outside this feature: the operator selects where
passive capture runs. The fixed helper updates health and AF_PACKET configuration
together, retaining unrelated text, file ownership/modes and ACLs. PyYAML parses
the supported single-interface document; complex/ambiguous configurations refuse
automated editing. A reviewed digest binds the request to files, link identity
and sensor state. No caller-selected unit, path or executable is accepted.

Reuse the private IDS transaction journal and shared controller lock for backups,
strict validation, stop/replacement/start, interface verification and recovery.
Restore only owned state; unknown command outcomes and external changes require
explicit administrator restoration. Stopped sensors stay stopped. Permit the
fixed distribution-service AF_PACKET path used in the Kali manual test, retaining
the Debian 13 managed-unit restart gate and all public IPS/rule-promotion gates.
Existing alert-delivery checkpoints retain their original source identity and
require explicit acknowledged resync after a change; queued events are preserved.

Regression covers replacement, metadata, default-no selection, validation and
restart failures, interrupted recovery and drift. Actual installed hardware
switching is a separate check. Rollback can restore the two saved configurations
and the prior running state, with private backups retained for inspection.

## AD-015 — Configure capture from OS-selected connection (2026-12-09)

Extend AD-014 selection with automatic detection on explicit request. Determine
the interface chosen for fixed Internet destinations by IPv4/IPv6 kernel route
lookups under the caller's UID policy. Inspect FIB next hops; require agreement
between usable address families and a supported up interface. Unreliable,
conflicting or multipath choices require manual selection. Keep manual capture
targets for local/specialized traffic; do not infer all policy-routed flows.

The privileged API accepts no caller-selected destination, UID or route command.
It independently resolves automatic requests and binds the result to preview,
validation, replacement and runtime verification. Use the same fixed targets,
transaction ownership, rollback and recovery as AD-014. Matching menu settings
produce a read-only no-change result. Add iproute2 and regression for route
failures, split families, multipath, connection changes and default selection.
This extends configuration usability without adding a background handover daemon
or changing IPS, release, physical hardware or sustained-capacity gates.

## Change policy

An architecture decision may change through a new dated decision record that states:

- the reason for the change;
- affected requirements and threats;
- compatibility and migration impact;
- added or changed tests;
- rollback behavior.

Changing a baseline does not waive an acceptance gate.
