# Licensing

PikoProbe uses two licenses. Each source file states its license in an `SPDX-License-Identifier` line.

| Path | License | Why |
|---|---|---|
| `cmd/agent/` | Apache-2.0 | Anyone can run, package and modify the agent on their servers |
| `internal/agent/` | Apache-2.0 | |
| `internal/measure/` | Apache-2.0 | |
| `internal/policy/` | Apache-2.0 | Shared by agent and controller |
| `internal/proto/` | Apache-2.0 | Shared by agent and controller |
| `cmd/controller/` | AGPL-3.0-only | Anyone can self-host it; a modified version offered as a network service must publish its source |
| `internal/controller/` | AGPL-3.0-only | |
| `internal/store/` | AGPL-3.0-only | |
| `web/` | AGPL-3.0-only | |
| Documentation and deployment files | Apache-2.0 | |

The full texts are in [LICENSE](LICENSE) (GNU AGPL 3.0) and [LICENSE-APACHE](LICENSE-APACHE) (Apache 2.0).

The Apache-2.0 packages do not import any AGPL-3.0 package, so the agent binary is Apache-2.0 only.
