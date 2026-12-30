# SEC//OPS Honeypot connector

Meercata forwards selected Suricata alerts to a separately deployed SEC//OPS
receiver over HTTPS. The receiver must support the Meercata event and pairing
APIs. For example, a deployment might use
`https://secops.example.test/api/honeypot/meercata/events`.
Set `max_priority = 3` under `[alert_forwarding]` to include P1, P2 and P3.
The default cutoff is P2. Use [IDS alert delivery](IDS-ALERT-DELIVERY.md)
to configure the sender and schedule.

## Optional capture and network reports

With a compatible receiver, enable [capture reporting](IDS-ALERT-DELIVERY.md#capture-reporting)
to see the recent drop rate and report freshness for each sensor. Sharing
[interface network details](IDS-ALERT-DELIVERY.md#interface-network-details)
requires a separate opt-in for the selected HTTPS endpoint.

## Manage forwarding

Before changing an existing registration, use **2 → 9 → 6** in a root
terminal to pause automatic forwarding. Confirm the worker is idle.
Suricata continues capturing. An enabled timer starts again at boot.

After pairing, choose **2 → 9 → 7** to verify the destination and resume.
Queued and unread alerts go to the active registration. Check **2 → 9 → 8**
for the last batch and **2 → 9 → 2** for current queue health.
Dead letters need separate review. SEC//OPS stores accepted alerts under
the active sensor ID. The priority heatmap groups P1–P3 events by their
original detection time.

## API connection details

Use `meercata alert-delivery connection` or **2 → 9 → 5 → 1** to inspect
the receiver URL and hostname. The key is hidden by default. A root
operator can reveal the key in a private terminal using option **3**.

## Pair a sensor-generated key

Use a compatible SEC//OPS receiver and Meercata dev31 or later. The administrator page
and the sensor must reach the same receiver. Use its trusted HTTPS hostname.
Never paste a sensor key in a command, screenshot, ticket or chat.

1. Open the root Meercata menu and choose **2 → 9 → 5 → 2**. Enter the exact
   sensor ID. For an unconfigured receiver or a changed destination, use option
   **4** with the full HTTPS events URL. The configured CA file or system trust
   store must already trust that destination.
2. Review the ID, configured capture interface and URL. Confirm the prompt
   to display a pending key and allow local activation when the administrator
   approves it. Keep this terminal open for up to five minutes.
3. In **Administrator maintenance → Meercata API management**, choose
   **Add sensor** under **Pair new sensor**, or **Pair sensor key** on
   the intended enabled sensor.
   Enter the exact ID and interface. Paste only the new 43-character key.
4. Select **Test connection**. The sensor contacts the receiver over HTTPS.
   The test verifies the key, sensor ID and configured interface without
   inserting an event or interrupting the existing key.
5. After a match choose **Activate connection**. This replaces the receiver
   credential. Meercata checks the active credential again and saves it
   locally. Wait for confirmation in the terminal. Clear the clipboard
   and scrollback. Cleanup of the clipboard is manual.
6. Use **2 → 9 → 5 → 5** to test the active connection again. Test real
   delivery separately. A full queue, disabled timer or unavailable storage
   can still prevent delivery. Never clear or replay failed alerts as a
   connectivity test.

To remove a registration, open **Honeypot project → Manage sensors and API
access**. Choose **Delete sensor** on the intended card and confirm the
exact ID. SEC//OPS removes that registration and its key. Meercata keeps
running and may queue further deliveries. Update or disable forwarding on
the device if needed. Accepted events remain in Honeypot under **History
only**. Reusing the ID reconnects the same history.

Equivalent root commands are available for sensor pairing.

```bash
meercata alert-delivery pair generate
meercata alert-delivery pair configure
meercata alert-delivery pair resume
meercata alert-delivery pair test
```

If the terminal closes during activation, use **2 → 9 → 5 → 6**. The
pending key stays in a root-only file in the credential directory. Resume
with the same key before starting a new one. Changes to the underlying
configuration or active key block resumption. A portal restart clears
unactivated tests. The pairing key is independent of the package signing
passphrase. Existing delivery timers keep their previous settings. The
shared monitor and IDS delivery credential also applies to pending events.
Changing a destination creates a separate credential file and switches
the configuration atomically. The original file remains for administrator
review. No new service or background listener is added to Meercata.
