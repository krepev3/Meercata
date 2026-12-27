# EVE rotation preflight

The Kali Suricata policy inspected on 10 December 2026 uses rename/create and
immediate compression. The installed alert forwarder resumes a rotated source
only from the retained, uncompressed eve.json.1. The distribution policy needs
delaycompress before unattended forwarding/rotation qualification.

The recorded preflight
used temporary ordinary-user logs, the real logrotate binary and the installed
forwarder. Immediate compression produced eve.json.1.gz and source-gap refusal.
With delaycompress, eve.json.1 remained readable and alerts before/after rotation
were both queued with no gap. The fixture used a no-op postrotate hook; it did
not rotate host logs or test the real sensor's reopening/permissions.

The existing SIGHUP hook references the same PID-file path configured in
suricata.service. The live PID-file contents could not be independently read
from the development session.

The reviewed host change is to insert delaycompress immediately after compress,
preserving rotation count, creation and reopening directives:

    compress
    delaycompress
    create

Run these commands in the root terminal. The backup is outside the directory
that logrotate reads, and numbered backups preserve earlier copies:

```bash
mkdir -p "$HOME/meercata-ids-test"
cp -a --backup=numbered /etc/logrotate.d/suricata \
  "$HOME/meercata-ids-test/suricata.logrotate.before-delaycompress"

if ! grep -q '^[[:space:]]*delaycompress[[:space:]]*$' /etc/logrotate.d/suricata; then
  sed -i '/^[[:space:]]*compress[[:space:]]*$/a\    delaycompress' /etc/logrotate.d/suricata
fi

logrotate --debug /etc/logrotate.conf \
  > "$HOME/meercata-ids-test/logrotate-debug.txt" 2>&1
printf 'logrotate validation exit code: %s\n' "$?"
grep -n 'delaycompress' /etc/logrotate.d/suricata
grep -nE 'error:|suricata' "$HOME/meercata-ids-test/logrotate-debug.txt"
```

Debug mode validates without rotating logs or writing rotation state. Preserve
and inspect any reported error before proceeding. On 10 December 2026 the
operator applied this edit and obtained validation exit 0.
The development session independently confirmed the one-line change, root
ownership/mode and unchanged sensor identity. Existing rotated files are not
recovered or renamed by this edit.

This retains only the previous uncompressed generation. Forwarding that falls
behind a further rotation still requires explicit source-gap handling. Real
sensor reopen behavior, service-user readability and delivery across a rotation
remain checks for the subsequent continuity test.

The [extended local delivery mode](IDS-ALERT-DELIVERY-LOCAL.md) now provides that
root-run test: six scheduled checks with unread alerts on both sides of one
real Suricata rotation. It backs up numbered archives before applying normal
retention and preserves those backups afterward. The
11 December 2026 host result
passed all eight canary/receipt matches, six distinct timer checks and cleanup.
Both reported EVE inodes and the unchanged sensor identity were independently
observed afterward. This closes the measured real reopening/readability and
rotation-delivery check; long-duration retention/outage coverage remains open.
