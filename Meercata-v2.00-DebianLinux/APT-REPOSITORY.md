# Meercata signed APT repository qualification

## Scope

Dev15 qualifies the Meercata package trust path through a signed APT repository. It proves that Debian APT accepts only metadata signed by an explicitly pinned key, binds the downloaded package to the signed metadata hashes, installs revision 1, upgrades to revision 2, and removes Meercata without deleting protected data.

This is a disposable qualification repository, not a production publishing service. The signing key is generated inside the container, is marked qualification-only, expires after eight days, and is destroyed with the container.

## Safety boundary

The qualifier reuses the root/container/Debian 13/exact-image-digest guard and additionally requires loopback to be the only network interface and the route table to be empty. Run it only in a new disposable container with the project mounted read-only:

```text
python3 -m meercata.apt_repository_qualifier /absolute/new/workspace \
  --source-root /absolute/read-only/source \
  --confirmation I_UNDERSTAND_THIS_IS_A_DISPOSABLE_DEBIAN_13_CONTAINER \
  --image-digest sha256:3a39a0592364683e6bab97937b72cad5a8fa6dcbbee90edb3bb48c7f8e94f258
```

The disposable image must already contain `apt-utils`, `gpg`, `gpg-agent`, `sqv`, Python, sudo, systemd, and the exact qualified Suricata packages. Debian and Suricata dependencies are provisioned from the official authenticated Debian repositories before the decisive container is started with networking disabled.

## Repository construction

For revisions `2.0.0~dev15-1` and `2.0.0~dev15-2`, the qualifier:

1. builds and verifies the native package through the existing deterministic builder;
2. creates `Packages` and deterministic `Packages.gz` indexes plus SHA-256 by-hash objects;
3. creates a fixed-date `Release` with `Valid-Until`, `Acquire-By-Hash`, and SHA-256-only index bindings;
4. signs both `Release.gpg` and clear-signed `InRelease` with an ephemeral RSA-3072 key;
5. independently verifies the `InRelease` payload and signer fingerprint with `sqv`;
6. configures APT with only the local repository and an explicit `Signed-By` keyring.

No `trusted=yes`, `Trusted`, insecure-repository allowance, unauthenticated-package allowance, dependency bypass, or shell-built command is used. Omitting the deb822 `Trusted` override is intentional: APT derives trust from successful verification against the pinned `Signed-By` key.

## Ten qualification checks

- exact disposable Debian 13 container identity and network isolation;
- exact preinstalled dependency versions;
- bounded ephemeral signing-key identity and fingerprint;
- two hash-bound repository revisions;
- rejection when the repository is pinned to the wrong key;
- rejection after signed metadata is changed;
- rejection after the package bytes are changed without updating signed metadata;
- authenticated revision-1 installation;
- authenticated revision-1 to revision-2 upgrade;
- normal removal with protected-data preservation.

The schema-valid result is retained as `qualification-evidence/apt-repository-dev15.json`. A successful report is `apt-repository-qualified`, not `production-qualified`.

## Remaining release work

Production publishing still requires an approved signing-key owner and custody system, rotation and revocation procedures, a release builder/toolchain policy, repository access controls, HTTPS and mirror/CDN delivery, monitoring and availability objectives, and an incident runbook. Crash/reboot recovery, IPS/NFQUEUE behavior, retention, and purge remain separate installed-host gates.

## Private laptop channel

The optional development channel requires a locally managed signed APT
repository at `https://127.0.0.1:8743/` and a trusted certificate for the
loopback address. A dedicated listener serves only the
APT directory. Local users can read the packages. Other machines cannot
connect directly. No SEC//OPS API token is used. There is no GitHub polling,
remote publishing, scheduled installation or system-wide APT source.

### Check and install

Choose **9 → Update Meercata** on the main menu or run the equivalent
command below. Opening the menu leaves the repository untouched. The
private channel and the public GitHub downloads are independent.

```bash
meercata --update
```

Regular users can check for updates. In a root terminal, the same command
offers to install a newer version. From a regular terminal use
`sudo /usr/bin/meercata --update` for installation. Review the package
version and digest. Enter accepts the default of no. Piped input and
noninteractive output are check-only. An up-to-date result or cancellation
returns to the menu with capture and timers untouched. On success option 9
replaces the old menu process with the installed menu in the same terminal.
The standalone command returns to the shell. Run `meercata --version` for
the Python version or `dpkg-query -W meercata` for the Debian revision.

APT reads a fresh index with a dedicated Signed-By key at
`/etc/meercata/updates/archive.gpg`. HTTPS and signature verification,
a 30-day signed expiry and a single-package simulation precede installation.
The updater verifies the downloaded size, hash and Debian identity before
interrupting services. Dev34 and later use this sequence under the controller lock.

1. Check for passive IDS operation and save the running capture unit and
   active timers. Active IPS or an ambiguous service state blocks installation.
2. Pause the timers and allow monitoring, recovery and delivery jobs to finish.
   Other installed menus and watches exit at idle prompts and read boundaries.
   Finish any open pairing prompts first. Close older clients manually on the
   first upgrade. A busy command blocks installation before capture stops.
3. Stop the running passive sensor and verify shutdown before replacing files.
   **Packets that arrive while Suricata is stopped cannot be inspected.**
4. Verify the installed version. Restart the original sensor, wait for systemd
   readiness and restore the previously active timers. A stopped sensor stays
   stopped. Boot settings, queued alerts and SEC//OPS are left alone.

The private update command uses the same service sequence. Existing menus
use the updater version they started with until replaced.

### Recovery

On an interrupted installation, the updater attempts to restore the previous
distribution Suricata service and leaves timers paused for review. The managed
engine also requires an intact Meercata package. If capture cannot be confirmed,
check the reported service immediately. Inspect `dpkg --audit` and the
`active-sensor` and `active-timers` files in the reported private directory
under `/var/backups/meercata-upgrade-*`. Resolve package configuration, check
the previous sensor with `systemctl status`, and restore only the previously
active timers. Inspect `meercata health` and the delivery journal.
If a build needs reverting, publish the reviewed previous code under a
higher revision. The updater refuses downgrades.

### Public package

The public build includes the update client. Operators supply their own
trusted channel and keyring. The GitHub installer includes no signing
keys, deployment scripts or live server configuration. Use the project's
download links to update a standalone installation.
