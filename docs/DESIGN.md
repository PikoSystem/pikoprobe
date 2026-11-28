# PikoProbe design

Status: draft 0.2 (2026-11-28). Version 0.1 of the code follows this design with the recommended defaults. Decisions still marked **[decide]** can change before a public release. Section 13 lists where the code differs from the first draft.

## 1. What PikoProbe is

PikoProbe is an open-source, self-hostable network measurement platform. Small agents ("probes") run on servers in different networks and continuously measure latency, loss, DNS and HTTP performance to each other and to chosen targets. A controller schedules the tests, stores the results and shows them as a live latency matrix, a map and long-term history, with an API and downloadable datasets.

One-line pitch: **continuous latency and reachability monitoring between datacenters, with history, in one `docker compose up`.**

## 2. Where it fits (honest positioning)

| Project | Model | What PikoProbe does differently |
|---|---|---|
| [Globalping](https://github.com/jsdelivr/globalping) | Open source. On-demand ping, traceroute, DNS, MTR and HTTP from a large community probe network | PikoProbe is built around **scheduled, continuous** measurements and **long-term history**, and the whole stack is meant to be self-hosted |
| [RIPE Atlas](https://atlas.ripe.net/) | Probe firmware is open source (GPLv2); the platform is run by the RIPE NCC | PikoProbe can be run by anyone, privately or publicly |
| [perfSONAR](https://www.perfsonar.net/) | Open source, mature, used by research and education networks, strong on throughput | PikoProbe aims for a much smaller install: one static agent binary and one compose file, aimed at hosting providers, SREs and small ISPs |

We do not claim to replace any of them. The gap we target: a lightweight, modern, self-hosted **mesh with history**, plus an optional public network that publishes open data.

## 3. Goals and non-goals

Goals
- Agent: one static Go binary, under 20 MB, runs as non-root, outbound connections only, Linux amd64/arm64.
- Install the full stack with `docker compose up`. Target: one 2 vCPU / 4 GB server for up to about 100 probes (not load-tested yet).
- Measurements: ICMP ping, TCP connect, DNS, HTTP(S) timing in the MVP; traceroute/MTR later.
- Latency matrix, per-pair history (raw 30 days, hourly rollups kept long term), outage detection.
- Public REST API and open datasets (CSV/Parquet).
- Safe by design: probes cannot be turned into an attack or scanning tool.

Non-goals (for now)
- Arbitrary commands on probes. Never.
- Bandwidth tests as a default (opt-in only, rate-limited, phase 3).
- Replacing full observability stacks; we export to Prometheus instead.
- Windows probes.

## 4. Architecture

```
 probes (Go agent)                    controller                         users
 ┌──────────────┐ HTTPS, signed  ┌────────────────────┐   HTTPS   ┌──────────────┐
 │ scheduler     │◀──────────────│ API + scheduler     │──────────▶│ web UI / API  │
 │ ping/tcp/dns/ │  outbound only │ probe registry      │           │ datasets      │
 │ http workers  │───results────▶│ ingest              │           └──────────────┘
 └──────────────┘                └─────┬─────────┬────┘
                                         │         │
                                  PostgreSQL   ClickHouse
                                  (metadata)   (results, rollups)
```

- **Agent** connects out to the controller over HTTPS. It opens no listening ports. Every request is signed with the agent's Ed25519 key. It polls a signed list of measurement definitions every 60 seconds, runs them on its own timers and uploads results in batches every 10 seconds. If the controller is unreachable it keeps running its last schedule until that schedule expires (6 hours) and buffers results on disk (64 MB cap).
- **Controller**: Go service. Probe enrollment, measurement definitions, per-target budgets, ingest, query API, web UI.
- **PostgreSQL**: probes, users, targets, measurement definitions, API keys.
- **ClickHouse**: results, over its HTTP interface (no native driver). Raw rows kept 30 days. Materialized views keep 1-minute rollups for 90 days and 1-hour rollups indefinitely, with sums, min and max (average and loss are derived). Percentiles come from raw rows, so they are available for the last 30 days.
- **Web UI**: server-rendered HTML (Go templates). Charts are SVG built on the server, so pages need no JavaScript. A map is planned.

**Stack (used in 0.1):** Go + PostgreSQL + ClickHouse + Go templates. The only third-party Go module is pgx.

## 5. Measurements

| Type | MVP | Notes |
|---|---|---|
| ICMP ping | yes | Unprivileged ICMP sockets (`net.ipv4.ping_group_range`) or `CAP_NET_RAW`; IPv4 and IPv6; Linux only |
| TCP connect | yes | Handshake time to host:port |
| DNS | yes | Query time and answer, UDP and TCP, chosen resolver |
| HTTP(S) | yes | DNS, connect, TLS, first byte, total; status code; no body stored |
| Traceroute / MTR | phase 2 | Paris-traceroute style, ASN annotation |
| Throughput | phase 3 | Opt-in per probe, capped size and frequency |

Default schedule: every 60 s for mesh pings, every 5 min for DNS/HTTP. Each agent runs at most 8 measurements at once and reports its load average. The controller stretches target intervals so the whole network stays within 60 measurements per minute per target.

## 6. Security and abuse model

This is the part that decides whether the project survives.

1. **No commands, only typed measurements.** The agent only understands the measurement types above with validated parameters.
2. **Target policy enforced twice** (controller and agent): no private, loopback, link-local, multicast or bogon ranges; no ports outside an allowlist for TCP/HTTP; per-target global rate limits; a public opt-out list that any network operator can use.
3. **Budgets:** per target, per probe and per user caps on measurements per minute.
4. **Identity:** each agent generates an Ed25519 key on first start and enrolls with a one-time token (only its SHA-256 is stored). Every agent request is signed and must be within 5 minutes of the controller's clock; result batches carry an ID so replays are dropped. The controller signs measurement lists; the agent pins the controller key and rejects unsigned, altered or expired lists.
5. **Least privilege:** agent runs as its own user with only `CAP_NET_RAW` (or none with unprivileged ICMP). Systemd unit with `ProtectSystem=strict`, `NoNewPrivileges=yes`.
6. **Supply chain:** reproducible builds, signed releases (cosign), SBOM. Auto-update only to signed releases and off by default.
7. **Privacy:** probe owners choose what is public (city-level location, ASN). Exact IPs of community probes are never published.
8. **Abuse contact** and a documented takedown process from day one.

## 7. Public network, open data and search

If we run a public instance (for example at a PikoSystem domain):
- Publish hourly rollups as open data under CC BY 4.0, with methodology, probe metadata and known limitations.
- Public pages: overview matrix, per-city and per-provider pages, per-pair history pages.
- **Search policy** (from the Google research file, section 13.1): thousands of near-identical "A to B latency" pages would look like scaled or doorway content. Only pairs with enough probes, enough history and an explanatory summary get indexed and listed in the sitemap; the rest are `noindex, follow` and stay crawlable. No invented numbers, no fake freshness: dates shown are the real data dates.
- Organization schema with `sameAs` to the GitHub org; dataset pages with `Dataset` structured data matching the visible content.

**[decide] Public instance:** run one from the start, or ship the self-hosted software first and add the public network in phase 2. Recommendation: phase 2, after the security model has been tested on our own servers.

## 8. Licensing

**Used in 0.1** (see LICENSING.md):
- Agent and the packages it uses: **Apache-2.0** (easy for anyone to run on their servers).
- Controller, storage and web UI: **AGPL-3.0-only** (anyone can self-host; a company that offers a modified version as a hosted service must publish its changes).

## 9. Repository layout (monorepo)

```
pikoprobe/
  cmd/agent/          agent binary
  cmd/controller/     controller binary
  internal/measure/   ping, tcp, dns, http, traceroute
  internal/policy/    target policy shared by agent and controller
  internal/proto/     JSON messages and Ed25519 signing
  internal/agent/     agent client, scheduler, spool
  internal/controller/ HTTP API, schedules, UI handlers
  internal/store/     postgres + clickhouse
  web/                templates, static assets
  deploy/             systemd unit, install script, Caddyfile
  compose.yaml, Dockerfile
  docs/               DESIGN.md, METHODOLOGY.md, API.md
```

Repo name: `PikoSystem/pikoprobe`. "PikoProbe" returned no GitHub repositories on 2026-11-28; check trademarks before a public launch.

## 10. Phases

| Phase | Scope | Done when |
|---|---|---|
| 0. Skeleton | Monorepo, CI (gofmt, vet, test, build), compose with Postgres + ClickHouse | `docker compose up` starts an empty controller. Done; the compose stack was tested on one server on 2026-11-28 |
| 1. MVP | Agent with ping/tcp/dns/http, enrollment, signed lists, ingest, rollups, latency matrix, pair history, Prometheus export | Our own 5 to 10 servers form a mesh and the matrix is correct when checked against manual `ping`. Code done and tested with PostgreSQL and ClickHouse on one server; not yet run on servers in different networks |
| 2. Network | Traceroute/MTR with ASN data, outage detection and alerts, public API with keys, community probe enrollment, opt-out list | A public instance runs for 30 days without abuse incidents |
| 3. Data | Open datasets, dataset pages, throughput tests (opt-in), embeddable widgets | First dataset release with methodology |

## 11. Risks

- **Abuse** of probes (scanning, flooding). Mitigation: section 6, plus a slow public rollout.
- **Cost** of ClickHouse storage at scale. Mitigation: rollups and 30-day raw retention.
- **Data quality**: wrong probe locations, overloaded hosts. Mitigation: probes report load; results from overloaded probes are flagged; location checked against IP geolocation.
- **Our own network**: measurements from servers behind Iranian routing (seen during the vps-bench test on 62.60.213.134: about 250 ms to Hetzner Germany and under 3 Mbit/s) would distort European results. Such probes must be labelled by their real network path, not by the country an IP database reports.

## 12. Open questions for the owner

1. Stack and licenses: implemented with the recommended defaults (sections 4 and 8); confirm before a public release.
2. Public instance in phase 2, and on which domain? (section 7)
3. Which of our servers (outside Iran routing) can host the first probes?

## 13. Changes from draft 0.1

- **Transport:** signed HTTPS polling instead of WebSocket with mutual TLS. Each request carries an Ed25519 signature, so the agent needs no client certificate and the controller can sit behind any TLS proxy. Polling every 60 seconds is enough for schedules that change rarely. A push channel can be added later if schedules need to change faster.
- **Encoding:** JSON instead of protobuf. The messages are small and few; JSON keeps the agent free of code generation. The signed schedule payload is kept as raw bytes, so the signature covers exactly what was sent.
- **Rollups:** sums, min and max only, no stored percentiles. This keeps the ClickHouse schema simple; percentiles are computed from raw rows for the last 30 days.
