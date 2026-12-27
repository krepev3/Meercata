# Bounded download operating profile

For a single laptop, this observer measures the existing passive IDS while
three HTTPS downloads run over its configured capture interface. It records
actual application download rates and repeated installed health reports.

| Profile | Payload | Rate limit | Nominal time |
| --- | ---: | ---: | ---: |
| 1 Mbps | 15 MB | 125,000 bytes/s | 2 minutes |
| 3 Mbps | 45 MB | 375,000 bytes/s | 2 minutes |
| 5 Mbps | 75 MB | 625,000 bytes/s | 2 minutes |

Total requested payload is 135 MB (decimal), plus protocol overhead. Bodies are
discarded. Requests use bounded byte ranges from the
[Hetzner test file documented here](https://docs.hetzner.com/storage/object-storage/troubleshooting/bandwidth-latency-issues/).
A 1-KiB range probe returned HTTP 206 on this setup during preparation.
TLS verification stays enabled; proxy bypass and interface binding keep the
requested path explicit. There are no redirects or automatic retries.

Run from the project directory in the root terminal, for installed health access:

    python3 tools/observe_ids_download_load.py

Allow about 6–8 minutes. Keep the selected connection and the machine awake.
The observer checks health during each download and stops its download process
if health becomes unhealthy. An ordinary interrupt also stops the download.
The sensor, controller, credentials, timers and firewall are not changed.

The JSON report and raw health/transfer logs are saved in a new private
directory under /var/tmp, whose exact path is printed in the final report.
A pass requires all three requested byte ranges, HTTP 206, achieved rates
within the declared profile tolerance, all sampled health reports healthy,
advancing and consistent capture counters, no new capture drops, unchanged
sensor identity/restart count and unchanged controller/YAML/rule content hashes.
The report includes observed interval packet/drop deltas and sampled CPU/RAM.

Internet or server bandwidth can limit an attempted profile. A timeout, partial
response or insufficient achieved rate is recorded as a failed/limited attempt.
Retain the raw logs; this does not mean the sensor itself failed.

This is an operating profile of the current network path, not a maximum NIC or
IDS capacity result. HTTPS exercises encrypted-traffic capture and resources;
it does not qualify plaintext detection coverage. Suricata counters are not
independent injected-packet oracles. Sustained scheduled alert throughput,
external notifications, retention/rotation and extended soak remain open.

The 10 December 2026 Kali result
passed all three profiles at 0.992232/2.970632/4.920024 Mbps, with all 77 health
reports healthy, no new capture drops and unchanged sensor/protected files.
