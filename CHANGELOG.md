# Changelog

## 0.1.0 (unreleased)

First development version.

- Agent: ICMP ping (unprivileged ICMP sockets or CAP_NET_RAW), TCP connect, DNS over UDP and HTTP(S) timing.
- Agent: Ed25519 enrollment with one-time tokens, signed requests, verification of signed schedules, on-disk result spool.
- Target policy shared by agent and controller, enforced again after DNS resolution.
- Controller: mesh scheduling between online probes, per-target budget, result ingest with validation and duplicate detection.
- Storage: PostgreSQL for metadata; ClickHouse for results with 1-minute and 1-hour rollups; an in-memory store for development.
- Web UI: latency matrix, probe list and per-pair history charts, rendered on the server without JavaScript.
- Public JSON API, admin API and Prometheus metrics.
- Docker Compose stack, hardened systemd unit and install script.
