# PikoProbe HTTP API

All responses are JSON. Times are RFC 3339 in UTC; durations are in milliseconds unless the field name says otherwise.

## Public API

No authentication. Probe IP addresses and keys are never included.

### `GET /api/v1/probes`

```json
[
  {
    "id": "pt7n5n3iktdo56",
    "name": "fra-1",
    "city": "Frankfurt",
    "country": "DE",
    "provider": "Example Hosting",
    "version": "0.1.0",
    "load1": 0.12,
    "online": true,
    "last_seen": "2026-11-28T09:10:00Z"
  }
]
```

### `GET /api/v1/matrix`

Summary of the last 15 minutes for every probe and measurement.

```json
{
  "window_seconds": 900,
  "generated": "2026-11-28T09:10:05Z",
  "cells": [
    {
      "probe_id": "pt7n5n3iktdo56",
      "measurement_id": "mesh:paysvztrijwywy",
      "kind": "ping",
      "target": "par-1",
      "dst_probe_id": "paysvztrijwywy",
      "samples": 15,
      "sent": 75,
      "received": 75,
      "loss": 0,
      "rtt_p50_ms": 11.204,
      "rtt_avg_ms": 11.391,
      "last": "2026-11-28T09:09:41Z"
    }
  ]
}
```

Measurement IDs are `mesh:<probe id>` for probe-to-probe pings and `t:<target id>` for targets. For mesh cells, `target` is the destination probe's name.

### `GET /api/v1/history?probe=ID&mid=MEASUREMENT&range=24h`

`range` is one of `1h`, `6h`, `24h`, `7d`, `30d`, `365d`. Ranges up to 24 hours come from 1-minute rollups, longer ones from 1-hour rollups.

```json
{
  "probe_id": "pt7n5n3iktdo56",
  "measurement_id": "mesh:paysvztrijwywy",
  "range": "24h",
  "step_seconds": 600,
  "points": [
    { "time": "2026-11-28T09:00:00Z", "sent": 50, "received": 50, "loss": 0,
      "rtt_avg_ms": 11.4, "rtt_min_ms": 10.9, "rtt_max_ms": 14.2 }
  ]
}
```

### `GET /metrics`

Prometheus text format: `pikoprobe_probe_up`, `pikoprobe_rtt_p50_ms` and `pikoprobe_loss_ratio`, over the same 15-minute window as the matrix.

## Admin API

Send `Authorization: Bearer $PIKOPROBE_ADMIN_TOKEN`. The admin API is disabled when the token is not set.

| Method and path | Body | Result |
|---|---|---|
| `POST /v1/admin/enroll-tokens` | optional `{"ttl_hours": 24}` (1 to 720) | `{"token": "ppe_...", "expires_at": "..."}`. The token is shown once; only its hash is stored |
| `GET /v1/admin/probes` | | All probes, including their last seen IP |
| `DELETE /v1/admin/probes/{id}` | | Removes a probe. Its agent can no longer authenticate |
| `GET /v1/admin/targets` | | All targets |
| `POST /v1/admin/targets` | a target, see below | The created target |
| `DELETE /v1/admin/targets/{id}` | | Removes a target |

Target fields:

| Field | Kinds | Default |
|---|---|---|
| `name` | all | the target |
| `kind` | `ping`, `tcp`, `dns`, `http` | required |
| `target` | host or IP; resolver IP for `dns`; URL for `http` | required |
| `port` | `tcp` | required; one of 22, 53, 80, 443, 853, 8080, 8443 |
| `query`, `qtype` | `dns` | `qtype` defaults to `A`; also `AAAA`, `NS`, `MX`, `TXT` |
| `count` | `ping` | 5 (1 to 10) |
| `interval` | all, seconds | 60 for ping, 300 otherwise (30 to 3600) |
| `timeout` | all, seconds | 2 for ping, 5 otherwise (1 to 30) |

The controller may run a target less often than its interval so that all probes together stay within 60 measurements per minute per target.

## Agent API

Used only by `pikoprobe-agent`.

- `POST /v1/enroll` with `{"token", "name", "public_key", "version", "city", "country", "provider"}`. Returns the probe ID and the controller's public key.
- `GET /v1/agent/schedule` returns `{"payload", "signature"}`: a schedule signed by the controller.
- `POST /v1/agent/results` with `{"batch_id", "load1", "results": [...]}`, at most 5000 results.

Agent requests carry `X-PikoProbe-ID`, `X-PikoProbe-Timestamp` and `X-PikoProbe-Signature`. The signature is Ed25519 over a context string, the method, the path, the timestamp and the SHA-256 of the body (see `internal/proto`).
