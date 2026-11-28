# Measurement methodology

This page explains what each number means, so results can be compared and their limits understood.

## Ping

- ICMP echo, 5 packets per run for the mesh (1 to 10 for targets), 200 ms apart.
- The agent waits up to the timeout (2 s for the mesh) after the last packet.
- Each packet carries a random 16-byte token, and only replies with that token from the target address count.
- `rtt_min`, `rtt_avg` and `rtt_max` are over the replies of one run. Loss is `1 - received / sent`.
- The agent uses an unprivileged ICMP socket when the kernel allows it (`net.ipv4.ping_group_range`) and a raw socket otherwise.
- RTT is measured in user space with Go's monotonic clock, so it includes a small scheduling delay on the probe. On a lightly loaded host this is usually well under a millisecond; probes report their load average so overloaded probes can be spotted.

## TCP connect

Time from starting the connection to a completed handshake. One attempt per run. The connection is closed immediately; no data is sent.

## DNS

One UDP query with recursion desired, sent straight to the chosen resolver, timed to the first matching response. `status` is the DNS response code; the run is OK only for NOERROR. Answers are not stored.

## HTTP(S)

One GET request with a new connection, so every run includes DNS, TCP and TLS setup:

| Field | Meaning |
|---|---|
| `dns_ms` | DNS lookup of the host |
| `connect_ms` | TCP handshake |
| `tls_ms` | TLS handshake |
| `ttfb_ms` | request start to the first response byte |
| `rtt_avg` | request start to the end of the body (at most 1 MiB is read) |

Redirects are not followed; a 3xx is recorded as is. The run is OK for status codes below 400. Proxy environment variables are ignored, so the probe measures its own network path.

## Aggregation

- The matrix shows the **median** of the per-run average RTT over the last 15 minutes, and loss over the same window.
- History uses rollups: 1-minute buckets for ranges up to 24 hours, 1-hour buckets beyond that. A bucket's average is the mean of the per-run averages; min and max are the extremes of the runs.
- Failed runs count toward loss but not toward RTT.

## Known limitations

- **Location is what the operator states.** Probe city and country are entered at enrollment and are not verified yet. IP geolocation databases are often wrong for hosting networks; a server whose traffic is routed through another country will show latency for that path, whatever its IP is registered as.
- **One path, one moment.** Internet routing is asymmetric and changes. A→B and B→A can differ.
- **Clock accuracy.** Result timestamps come from the probe's clock. Run NTP on probes.
- **ICMP may be deprioritized** by routers. For application latency, prefer TCP or HTTP targets.
