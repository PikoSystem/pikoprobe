<p align="center">
  <img src="docs/social-preview.png" alt="PikoProbe: self-hosted network latency monitoring with a live latency matrix between servers" width="760">
</p>

<h1 align="center">PikoProbe: self-hosted network latency monitoring</h1>

<p align="center">
  Continuous ping, TCP, DNS and HTTP measurements between your servers and datacenters,<br>
  with a live latency matrix, long-term history and a public API. One agent binary, one <code>docker compose up</code>.
</p>

<p align="center">
  <a href="LICENSING.md"><img alt="License: AGPL-3.0 controller, Apache-2.0 agent" src="https://img.shields.io/badge/license-AGPL--3.0%20%2F%20Apache--2.0-1463ff"></a>
  <img alt="Go 1.22+" src="https://img.shields.io/badge/go-1.22%2B-0a1630">
  <img alt="Platform: Linux" src="https://img.shields.io/badge/agent-linux%20amd64%20%7C%20arm64-0f2550">
  <img alt="Status: early" src="https://img.shields.io/badge/status-early%20development-9cc0ff">
</p>

---

PikoProbe runs a small agent on each of your servers. The agents measure latency, packet loss, DNS and HTTP timing to each other and to targets you choose, on a fixed schedule. A controller collects the results, keeps raw data for 30 days and hourly rollups indefinitely, and shows them as a latency matrix and per-pair history charts.

It is built for hosting providers, SREs and small ISPs who want to know how their network behaves over weeks, not only when someone runs a manual `ping`.

> **Status:** early development (0.1). The measurement, storage and UI core works and is tested. Traceroute, alerts and the public probe network are planned; see the [roadmap](#roadmap).

## Features

- **Mesh latency matrix**: every probe pings every other online probe once a minute (5 packets).
- **Targets**: add ping, TCP connect, DNS (A, AAAA, NS, MX, TXT) and HTTP(S) targets that every probe measures.
- **HTTP phase timing**: DNS, connect, TLS, first byte and total time. Redirects are reported, not followed. Bodies are never stored.
- **History**: raw results 30 days, 1-minute rollups 90 days, 1-hour rollups kept indefinitely (ClickHouse).
- **Server-rendered UI**: no JavaScript; works in any browser; charts are plain SVG.
- **Public JSON API** and **Prometheus** `/metrics`.
- **Safe by design**: agents open no ports and run only signed, typed measurements. See [Security model](#security-model).
- **Small agent**: one static Go binary of about 5 MB, runs as a non-root user with only `CAP_NET_RAW`.

## How it compares

| Project | What it is | Where PikoProbe differs |
|---|---|---|
| [Globalping](https://github.com/jsdelivr/globalping) | On-demand ping, traceroute, DNS, MTR and HTTP from a large community network | PikoProbe focuses on scheduled, continuous measurements with long-term history, and you host all of it |
| [RIPE Atlas](https://atlas.ripe.net/) | A large measurement network run by the RIPE NCC | PikoProbe is software you run yourself, privately or publicly |
| [perfSONAR](https://www.perfsonar.net/) | A mature toolkit used by research and education networks, strong on throughput | PikoProbe is a much smaller install: one binary per server and one compose file |

PikoProbe does not try to replace these projects. It fills a smaller gap: a lightweight, self-hosted mesh with history.

## Quick start

### 1. Run the controller

```bash
git clone https://github.com/PikoSystem/pikoprobe.git
cd pikoprobe
cp .env.example .env
# Set the three secrets; each one: openssl rand -hex 24
nano .env
docker compose up -d
```

The controller listens on `127.0.0.1:8080`. Put a TLS reverse proxy in front of it; [deploy/Caddyfile](deploy/Caddyfile) is a two-line example. Agents only connect to an `https://` controller.

To try it without databases, run the binary alone. It then keeps everything in memory:

```bash
go build -o bin/ ./cmd/...
PIKOPROBE_ADMIN_TOKEN=$(openssl rand -hex 24) ./bin/controller -listen 127.0.0.1:8080 -key ./controller.key
```

### 2. Create an enrollment token

```bash
curl -s -X POST -H "Authorization: Bearer $PIKOPROBE_ADMIN_TOKEN" https://probe.example.com/v1/admin/enroll-tokens
```

Tokens work once and expire after 24 hours (set `{"ttl_hours": N}` to change that).

### 3. Install an agent on each server

```bash
go build -o pikoprobe-agent ./cmd/agent     # or use a release binary
sudo bash deploy/install-agent.sh ./pikoprobe-agent https://probe.example.com ppe_YOUR_TOKEN \
  -name fra-1 -city Frankfurt -country DE -provider "Example Hosting"
```

The script creates a `pikoprobe` system user, enrolls the agent and starts the hardened systemd unit in [deploy/pikoprobe-agent.service](deploy/pikoprobe-agent.service).

### 4. Add targets (optional)

```bash
curl -s -X POST -H "Authorization: Bearer $PIKOPROBE_ADMIN_TOKEN" https://probe.example.com/v1/admin/targets \
  -d '{"name":"Cloudflare resolver","kind":"dns","target":"1.1.1.1","query":"example.com"}'
curl -s -X POST -H "Authorization: Bearer $PIKOPROBE_ADMIN_TOKEN" https://probe.example.com/v1/admin/targets \
  -d '{"name":"Website","kind":"http","target":"https://www.example.com/"}'
```

Open `https://probe.example.com/` for the matrix. The full API is in [docs/API.md](docs/API.md).

### Test one measurement from the command line

```bash
pikoprobe-agent measure -kind http -target https://www.example.com/
pikoprobe-agent measure -kind dns -target 1.1.1.1 -query example.com -qtype AAAA
```

## Security model

A network of probes must never become a scanning or flooding tool. PikoProbe enforces that in code:

1. **No commands.** The agent understands four typed measurement kinds with validated parameters, nothing else.
2. **Signed schedules.** The controller signs every schedule with Ed25519. The agent pins the controller key at enrollment and rejects unsigned, altered or expired schedules.
3. **Signed requests.** Each agent has its own Ed25519 key. Every request to the controller is signed, with a 5-minute timestamp window.
4. **Target policy, checked three times.** In the controller before signing, in the agent before running, and in the agent's dialer after DNS resolution. Private, loopback, link-local, multicast, documentation and other reserved ranges are refused. TCP and HTTP may only use ports 22, 53, 80, 443, 853, 8080 and 8443.
5. **Budgets.** Intervals are at least 30 seconds, and the controller stretches target intervals so the whole network sends at most 60 measurements per minute to any one target.
6. **Least privilege.** Outbound connections only, a dedicated user, `CAP_NET_RAW` only, and a strict systemd sandbox.
7. **Privacy.** Probe IP addresses are never shown in the UI or the public API.

Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## Configuration

| Controller variable | Meaning |
|---|---|
| `PIKOPROBE_POSTGRES` | PostgreSQL URL for probes, targets and tokens |
| `PIKOPROBE_CLICKHOUSE` | ClickHouse HTTP URL, `http://user:pass@host:8123/db` |
| `PIKOPROBE_ADMIN_TOKEN` | Enables the admin API; at least 24 characters |
| `PIKOPROBE_KEY` | Path of the signing key (created on first start) |
| `PIKOPROBE_BASE_URL` | Public URL, used for canonical links and the sitemap |
| `PIKOPROBE_PUBLIC` | `true` lets search engines index the matrix and probe list. Default: every page is `noindex` |
| `PIKOPROBE_TRUST_PROXY` | Read probe IPs from `X-Forwarded-For`; only behind your own proxy |
| `PIKOPROBE_ALLOW_PRIVATE` | Allow private targets, for fully private deployments |

Run `pikoprobe-agent -h` and `pikoprobe-controller -h` for all flags.

## Roadmap

- [x] Agent: ping, TCP, DNS, HTTP; enrollment; signed schedules; disk spool when the controller is down
- [x] Controller: ingest, PostgreSQL and ClickHouse storage with rollups, matrix, history, API, Prometheus
- [ ] Traceroute and MTR with ASN data
- [ ] Outage detection and alerts
- [ ] API keys and rate limits for a public instance; community probe enrollment; public opt-out list
- [ ] Open datasets (CSV, Parquet) with methodology
- [ ] Signed release binaries and an install script that verifies them

The design and its open questions are in [docs/DESIGN.md](docs/DESIGN.md). How numbers are measured is in [docs/METHODOLOGY.md](docs/METHODOLOGY.md).

## Development

```bash
go vet ./...
sudo go test -race ./...   # root lets the ICMP and DNS tests run; without it they are skipped
```

Pull requests are welcome. Please run `gofmt` and the tests first, and open an issue before large changes.

## License

The agent and the packages it uses are [Apache-2.0](LICENSE-APACHE). The controller and web UI are [AGPL-3.0](LICENSE). [LICENSING.md](LICENSING.md) lists which directory is which.

Maintained by [PikoSystem](https://github.com/PikoSystem), the team behind [PikoServer](https://pikoserver.com).
