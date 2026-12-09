# Full-ruleset IDS load profiling

`tools/qualify_ids_load_vm.py` profiles the immutable dev27 revision-2 package
under real Debian 13 systemd supervision. The ruleset is the complete active
ET/Open-based output of `suricata-update`, including Suricata's supplied event
rules, plus one original canary rule. This is a bounded VM baseline. Physical
NIC performance, deployment traffic capacity and extended soak are separate
acceptance gates.

## Inputs and isolation

Use the official Debian genericcloud build `20261116-2664`, with the image
SHA-512 recorded in [the installed monitoring procedure](MONITOR-SYSTEMD-VM.md).
Verify it on the host before booting. The executed fixture has four vCPUs,
4 GiB RAM, a 12 GiB overlay and QEMU user networking. Host SSH and seed HTTP
bind only to loopback. Use Debian 13 x86-64, systemd PID 1, root in the guest,
Suricata 8.0.x, `suricata-update`, `tcpreplay`, `ethtool`, OpenSSL and the native
package's declared dependencies.

Keep `/home/qualifier/meercata_2.0.0~dev27-2_all.deb` available. Its SHA-256 is
`dd1fedcbbb4958be3ae76f5fc6b6478e51d6484f6de588646ab2d2975a897816`.
The guard verifies this exact artifact, installed version and every manifest
payload file. The guest hostname must be `meercata-ids-load-vm`. The normal
managed IDS and alert timer must be disabled; start without an existing EVE log,
load workspace, replay namespace or test interfaces.

The tool creates a guest-only veth pair: `mrc-tx0` in namespace `mrc-load-tx`,
connected to `mrc-ids0` in the guest root namespace. Neither interface has an
IP address; the replay namespace has no routes. IPv6 and relevant offloads are
disabled on this pair, and guest IPv4 forwarding must already be off. The
managed sensor captures only `mrc-ids0`. The management NIC is never a replay
target. All PCAP addresses belong to documentation networks and all payloads
derive from the project's inert, original corpus.

## Provision the snapshot

Preserve the distribution Suricata YAML. Configure the fixture YAML with two
AF_PACKET workers on `mrc-ids0`, cluster-flow mode, mmap/TPACKETv3, one-second
statistics, standard EVE/socket paths and alert/statistics EVE output. Keep
distribution protocol/variable settings for the full ruleset. Provide a
root-controlled service-readable Meercata TOML with IDS mode, interface
`mrc-ids0` and `meercata-suricata-ids.service`, without delivery tables. Give the
service account read-only access to the root-owned sensor log directory/EVE.

Build the allowlisted ET/Open source in staging:

```text
suricata-update update -D /root/ids-load-source/data \
  -o /root/ids-load-source/rules \
  --suricata-conf /etc/suricata/suricata.yaml \
  --suricata /usr/bin/suricata --no-reload --no-test --fail
```

Record merged rule/archive hashes, active/disabled counts, updater version and
source URL. At least 40,000 active signatures and the four reviewed corpus
oracles must be present. Preserve the staged rules unchanged. Provision the
active rules from that exact output plus this one qualification-only rule:

```text
alert icmp any any -> any any (msg:"MEERCATA LOAD CANARY"; itype:8; content:"MRCLOAD28"; priority:1; sid:9902801; rev:1;)
```

Keep all active configuration/rule paths root-owned and not group/world
writable. Save `/root/ids-load-source/snapshot.json` with `base_rules` from
`summarize_ruleset(...).to_dict()`, `active_sha256`, `canary_sha256` and cached
archive hashes. The tool verifies the approved merged-file SHA-256 and requires
the active rule count to be exactly the base count plus one. Initial fixture
provisioning is an administrator operation; public live rule promotion remains
gated.

Copy these repository tools into `/home/qualifier`:

```text
tools/qualify_ids_load_vm.py
tools/ids_load_profile.py
tools/qualify_ids_alert_delivery_vm.py
tools/qualify_ids_alerts_vm.py
tools/observe_ids_load_oracles_vm.py
```

Before starting the load tool, start its read-only live oracle observer in a
separate guest terminal. It watches each replay and requires all five oracle
counts while the same sensor process is still active, before shutdown flushing:

```text
sudo python3 -B /home/qualifier/observe_ids_load_oracles_vm.py \
  --confirmation 'OBSERVE DISPOSABLE MEERCATA DEBIAN 13 LIVE IDS LOAD ORACLES' \
  --image-sha512 APPROVED_IMAGE_SHA512 \
  --package-sha256 dd1fedcbbb4958be3ae76f5fc6b6478e51d6484f6de588646ab2d2975a897816
```

Then run the main tool, only in the disposable guest:

```text
sudo python3 -B /home/qualifier/qualify_ids_load_vm.py \
  --confirmation 'QUALIFY DISPOSABLE MEERCATA DEBIAN 13 FULL RULESET IDS LOAD VM' \
  --image-sha512 APPROVED_IMAGE_SHA512 \
  --package-sha256 dd1fedcbbb4958be3ae76f5fc6b6478e51d6484f6de588646ab2d2975a897816 \
  --rules-sha256 APPROVED_MERGED_RULES_SHA256
```

Standard output is one JSON report; progress is on standard error. The rules
are fetched only during explicit fixture provisioning. A test run does not
download or change its approved snapshot.

## Profiles and reference oracles

The tool first rechecks hashes and the seven reviewed original PCAP cases.
Positive DNS, HTTP, TCP and UDP cases require their expected ET/Open signatures;
benign DNS/HTTP/TLS cases forbid those four signatures. Other rule alerts are
recorded and are not automatically classified as false positives.

`ids_load_profile.py` produces deterministic 1,000-packet blocks dominated by
benign DNS/HTTP/TLS traffic. Each block adds the four positive conversations and
one canary. Client addresses and ports separate flows within documentation
networks. Derived TCP conversations include payload acknowledgement and orderly
close so live passive detection does not depend on offline EOF flushing. IPv4,
TCP, UDP and ICMP checksums are regenerated and unit-tested. Original corpus
PCAP hashes remain frozen.

| Requested rate | Packets | Nominal replay time |
| ---: | ---: | ---: |
| 100 packets/s | 1,000 | 10 seconds |
| 1,000 packets/s | 10,000 | 10 seconds |
| 5,000 packets/s | 50,000 | 10 seconds |
| 20,000 packets/s | 200,000 | 10 seconds |
| 50,000 packets/s | 500,000 | 10 seconds |

Every derived profile is independently replayed offline against the full active
rules before live measurement. It must produce the exact five primary oracle
counts. Each live profile starts a fresh managed sensor through the ordinary
IDS transaction API. Harmless startup traffic supports the readiness/health
gate, then stops before counter baselines are captured. Packet counters must
settle before and after the bounded replay. Worker-local counters can remain
unchanged across several periodic EVE records; the harness waits beyond that
short plateau and uses graceful-shutdown totals for the final measurement.
The parallel observer independently confirms that the primary detections were
already present before shutdown; it does not generate traffic or change state.

The report records requested and achieved rates, actual replayed L2 bytes/time,
interface receive packets, decoded packets, kernel drops, all available Suricata
counter deltas, exact primary alert counts, sampled sensor CPU/RSS and available
guest memory. CPU percentages are relative to one core and can exceed 100%.
Mbps excludes physical-layer overhead. Injection failure or inconsistent packet
accounting refuses the result. A clean capture/oracle profile requires exact
sent/received/decoded counts, zero kernel drops, matching oracle counts and at
least 90% of the requested rate. A slower clean injector is labeled separately;
degraded higher-rate profiles remain observations, not successful capacity
claims. The two lowest-rate correctness profiles must pass. Sampled RSS is
bounded to 1.5 GiB.

## Alert delivery and pressure

Capture measurement pauses alert delivery to measure sensor behavior separately.
After each profile, ordinary service-user CLI runs drain the selected P1/P2
alerts through a temporary verified-HTTPS loopback collector. It compares every
selected per-signature count with unique collector acceptance. Drains use
`batch_size=100`, and their elapsed time, run count and pressure observations are
recorded. This does not establish sustainable throughput of the stock minute
timer or its default batch size of twenty.

A separate 1,200-packet canary burst deliberately fills the 1,000-item outbox.
Collection must refuse additional enqueueing with a durable pending intent.
Normal subsequent collection/delivery must recover every canary with zero dead
letters, no abandoned source gap and no lost intent. No external destination or
real credential is used.

On success or failure the guarded cleanup stops the sensor, removes its virtual
topology, restores the initial controller configuration and removes temporary
credentials/private keys. Successful qualification also verifies unchanged
rules/package/configuration and untouched health-monitor data. Preserve report
JSON and hashes on the host, then discard the guest and its SSH key.

## Interpreting the result

The [recorded dev27 revision-2 result](qualification-evidence/ids-load-dev27-rev2-validation-summary.json)
and [profile plot](qualification-evidence/ids-load-profile-dev27-rev2.png) cover
53,700 active base signatures plus the canary. All five short profiles matched
packet and primary alert counts, with zero measured kernel drops; the queue
pressure check recovered all 1,200 canaries. At 50,000 packets/s, peak RSS reached
1,023.68 MiB (26.1% of guest RAM), exceeding the default 25% warning budget.
Draining 2,000 selected alerts after that profile took approximately 106 seconds
with manual batches of 100. Sustained resource headroom and scheduled delivery
throughput therefore remain the next gates before extended soak testing.

Exact rule/archive inputs, fixture YAML and the initial counter-calibration
trace are retained locally in the Git-ignored directory
`dist/qualification-inputs/ids-load-dev27-rev2/`, with directory mode 0700 and
file modes 0600. Their hashes are in the result summary. Vendor rule text is
not included in committed evidence. The disposable VM, seed server, images and
SSH key were removed after the reports and input snapshot were saved.

The highest clean point is a tested point within the fixed rate range. It is
not a measured hardware maximum or a production recommendation. Ten-second
profiles do not establish sustained capacity, realistic traffic accuracy,
elapsed retention, full-root disk recovery or a 24–72-hour soak. Deployment
hardware, representative traffic, actual collector routing, sustained queue and
storage behavior, release controls and public IPS gates remain separate work.

Counter context: [Suricata statistics](https://docs.suricata.io/en/suricata-8.0.6/performance/statistics.html).
Replay options: [tcpreplay manual](https://tcpreplay.appneta.com/wiki/tcpreplay-man.html).
The profile's packet-loss comparison uses independently counted injected and
decoded packets, and reports kernel drops as a fraction of injected packets.
