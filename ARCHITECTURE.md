# ate-mesh architecture

Portable Elixir/OTP control plane, out-of-process Go gRPC adapters, and optional Envoy ingress data plane. Core identity, policy, session ownership, and audit run independently of optional wedges (agent coordination, sandbox ingress) and extensions (metering, Rust Envoy module, service pools, rate leases, ACP/Room frontends). Runtime code, proto schemas, the Helm chart, and TLA+ specs have no cluster-specific names or defaults.

```mermaid
flowchart LR
  Agent["Coding Agents (untrusted)"] -- "Wedge: POST /mcp" --> Core["Core: Control Plane (OTP :4000)"]
  Caller["Browsers / Callers (untrusted)"] -- "Wedge: HTTP / WS / gRPC" --> Envoy["Envoy 1.40.2 (optional sidecar)"]
  subgraph Control ["trusted: holds signing keys & SPIFFE mTLS cert"]
    Core -- "gRPC mesh.v1" --> Runtime["Runtime / Provisioner Adapters (Go)"]
    Envoy -- "ext_authz (fail-closed)" --> Core
    Envoy -- "single-use grant" --> Proxy["Mesh.StreamProxy"]
    Core <-. "extension: lease, keys, routes, policy, cuts (Unix socket)" .-> Module["libmesh_envoy.so (replaces StreamProxy)"]
    Core -. "extension: Reserve / Settle" .-> Meter["Meter Adapter (Go)"]
    Meter -. "SQL tx" .-> PG[("PostgreSQL (optional)")]
  end
```

| Layer | Component | Role | Code | Pin | Untrusted input | Credentials held |
| --- | --- | --- | --- | --- | --- | --- |
| Core + Wedges | `control` | Elixir/OTP core (`Policy`, `Session`, `Audit`, `Cluster`) plus opt-in wedge and extension supervisors (`OptInSup`) | [`control`](control) | Elixir 1.18.4 / OTP 27.3.4.19 | HTTP `/mcp`, `/.mesh/*`, sandbox proxy traffic | Ed25519 signing keys, AEAD reply key, SPIFFE dist TLS, optional upstream client certificate |
| Core | `proto` | Versioned `mesh.v1` gRPC contracts (`Runtime`, `Provisioner`, `Meter`) | [`proto`](proto) | protoc-gen-go 1.36.12 / protoc-gen-go-grpc 1.6.2 | None (schema only) | None |
| Core + Ext | `adapters` | Out-of-process Go gRPC servers (`substrate`, `kubernetes`, `meter`) | [`adapters`](adapters) | Go 1.27.5 / gRPC 1.86.0 | Caller credentials forwarded for verification | Substrate client certificate or token, K8s API token (env or file), Postgres DSN (optional) |
| Extension | `envoy-module` | Opt-in Rust Envoy dynamic module (`wedges.ingress.envoySidecar.dynamicModule`: off in chart defaults) replacing `Mesh.StreamProxy` and handling warm requests inside Envoy | [`envoy-module`](envoy-module/README.md) | Envoy 1.40.2 | Sandbox proxy traffic, session cookies, and bearer tokens | Grant, pseudonym, and caller-HMAC keys in memory; Envoy reads optional upstream client certificate |
| Packaging | `Dockerfile` | Control plane image `ghcr.io/jomcgi-org/ate-mesh`: the OTP release with its Erlang runtime, uid 65532 | [`Dockerfile`](Dockerfile) | Base images by digest | None (build image) | None |
| Packaging | `examples/Dockerfile` | Images of the three Go adapters, and the control plane with dev tools for Compose | [`examples/Dockerfile`](examples/Dockerfile) | Go 1.27 | None (build image) | None |
| Packaging | `envoy-module/Dockerfile` | Envoy image `ghcr.io/jomcgi-org/ate-mesh-envoy` with `libmesh_envoy.so` | [`envoy-module/Dockerfile`](envoy-module/Dockerfile) | Envoy 1.40.2 / Rust 1.99.1 | None (build image) | None |
| Packaging | `charts/ate-mesh` | Helm chart for single-replica or regional StatefulSet deployments | [`charts/ate-mesh`](charts/ate-mesh) | [Chart version](charts/ate-mesh/Chart.yaml) | None (manifests) | Optional generated cookie; references to TLS, signing, and adapter Secrets |
| Packaging | `charts/ate-mesh-substrate-adapter` | Helm chart for the Substrate adapter and its optional cgroup collector DaemonSet | [`charts/ate-mesh-substrate-adapter`](charts/ate-mesh-substrate-adapter) | [Chart version](charts/ate-mesh-substrate-adapter/Chart.yaml) | None (manifests) | References to TLS and bearer Secrets; projected ServiceAccount tokens |
| Tooling | `benchmarks` | Model-visible latency driver, 2,000-stream Envoy load harnesses, and 3-node cluster benchmark/soak runner | [`benchmarks`](benchmarks/README.md) | Envoy 1.40.2 | Fixture HTTP, WebSocket, and gRPC traffic | Fixture TLS key on the mock server only |
| Tooling | `observability` | Prometheus alert rules and Grafana dashboard for the control plane | [`observability`](observability) | promtool 3.15.1 / Grafana schema 39 | Metrics from `/metrics` | None |
| Tooling | `specs` | Formal TLA+ specs (`session_lifecycle`, `spend_conservation`, `stream_cut`) | [`specs`](specs) | TLC | None (models) | None |
| Tooling | `examples` | Local Docker Compose stack and declarative YAML configs (`coordination.yaml`, `ingress.yaml`) | [`examples`](examples) | Envoy 1.40.2 | Local dev fixtures only | Dev-only fixture tokens |

## Core control plane (always started)

`Mesh.Supervisor` (`control/lib/mesh/supervisor.ex`) boots the shared foundation under `rest_for_one` so the policy ETS table survives downstream reloads, and `Mesh.AuditSup` and `Mesh.OptInSup` restart downstream of `Mesh.SessionSup` (`MESH-12`). Most optional workers live inside `Mesh.OptInSup`, where each enabled feature gets its own isolated child supervisor and disabled features start zero processes; the three exceptions started directly by `Mesh.Supervisor` are `Mesh.WakeTasks` and `Mesh.Runtime.Wakes` (when `wedges.coordination` is enabled) and the `Mesh.StreamProxy` listener (when `wedges.ingress` is enabled without `envoy_module`).

- **Policy, keys, and audit:** `Mesh.PolicyStore` and `Mesh.Policy` evaluate default-deny directed tenant graphs. `Mesh.Keys` holds reply, session JWT, and charge signing key rings. `Mesh.AuditSup` enforces fail-closed audit writes for configured actions (`MESH-12`).
- **Regional peering:** Single replicas run without Erlang distribution by default. Multi-replica regional peers use mutual TLS and verify the SPIFFE URI SAN against `data_region` (`MESH-1`, `MESH-11`).
- **Runtime adapter pooling:** `Mesh.Adapter.GRPC.Pool` maintains eight HTTP/2 channels to `RuntimeService` and recycles each after at most 15 minutes so rotated TLS files take effect. `Mesh.Adapter.GRPC.Unary` writes each request in one frame and wakes the caller once under one absolute deadline, dropping work past deadline or from dead callers.
- **Control HTTP listener:** `Bandit` on port `4000` serves `/healthz`, `/readyz`, `/metrics`, and `/explain`, plus enabled wedge/extension endpoints.

## Wedge: Agent coordination (`wedges.coordination`)

Runs completely standalone with `wedges.ingress.enabled=false`: no Envoy sidecar, no `RouteSync`, no OIDC, and no PostgreSQL required.

- **Remote MCP and sessions:** `Mesh.MCP` serves stateless JSON-RPC on `POST /mcp` (`attach`, `park`, `detach`, `peers`, `set_topics`, `notify`, `ask`, `reply`, `mesh_inbox`, `ack`, `expose`, `unexpose`). `Mesh.Session` enforces epoch-ordered ownership handoff across replicas and binds `Mesh.ReplyToken` (`MESH-9`) to both durable actor UIDs so lower-trust workers answer an `ask` without seeing the sender's identity.
- **Wakeable agents:** When `wedges.coordination` is enabled, `Mesh.Supervisor` adds `Mesh.WakeTasks` (bounded by `limits.wake_bulkhead_max`) and `Mesh.Runtime.Wakes` to wake parked actors on incoming messages.
- **Optional durable mailboxes (chart default `memory`):** Setting `adapters.mailboxStore.backend=postgres` persists session inboxes and pending asks across replica restarts and starts `Mesh.ParkedLoader` under `Mesh.OptInSup` to reload wakeable actors.

## Wedge: Scoped sandbox ingress (`wedges.ingress`)

Runs independently of `wedges.coordination`. `Mesh.Ingress.EnvoyBootstrap` renders static Envoy routes with fail-closed `ext_authz`, and `Mesh.OptInSup` starts `Mesh.RouteSync` before ingress workers (`Login`, `WakeGate`, `UpstreamPool`, `StreamProxy`, and optional `Launcher`, `CallerCache`, and `EnvoyControl`).

```mermaid
sequenceDiagram
  participant Proxy as StreamProxy / libmesh_envoy
  participant Table as Stream Registry + Lease Epoch
  participant Control as RouteSync / EnvoyControl
  Proxy->>Table: Read lease epoch and register stream
  Control->>Table: Publish tombstone or policy change
  Proxy->>Table: Re-read epoch, grant, tombstones, and policy
  Control->>Table: Scan registry and cut matching streams
```

- **Auth before lookup (`MESH-7`):** `Mesh.Ingress.ExtAuthz` calls `ResolveEndpoint` only after `VerifyCaller` and policy evaluation succeed, so unauthenticated callers cannot trigger lookups or infer route existence from timing.
- **Race-free stream cuts (`MESH-4..8`):** `Mesh.StreamProxy` owns one process per stream and upstream socket, so killing the process closes both. Admission registers the stream in ETS before re-checking the lease epoch, single-use grant, tombstones, and policy; revocation writes first and scans second, guaranteeing at least one side sees the other. Lease expiry or restart allocates a fresh epoch reference so stale grants cannot redeem against a successor table.
- **Upstream connection pooling:** `Mesh.UpstreamPool` pools idle cleartext HTTP/1.1 connections for `GET`/`HEAD`, keyed by verified caller, target activation, and address. Routes without an activation never pool. Ownership changes are recorded before handoff, and retries happen only when a reused socket closes before any response bytes arrive.
- **Opt-in ingress caching (chart default off):** `caller_cache_ttl_ms` and `endpoint_stale_while_revalidate_ms` (chart defaults `0`) store HMAC-hashed verified callers and refresh endpoints strictly below `revocation_bound_ms`, still checking `RouteSync.revoked?` and policy on every request and failing closed on refresh errors. Replicas share refresh ages with peers only for the same live grant, after the peer's own first check, without re-broadcasting.
- **Route naming, durability, and failover:** `Mesh.Ingress.Hostname` accepts hex IDs unless `route_id_format=words` or `named_routes` is enabled. Multi-replica deployments require `postgres` `routeStore` so table locks serialize alias bindings and rebinds (bumping rebind generation, epoch, and revocation version atomically). `Mesh.Ingress.Login` embeds alias owner and generation in the OIDC handoff code and `__Host-` cookie, verified on every request. Under `postgres`, `Mesh.RouteSync.recover_routes/3` adopts orphaned grants from peers absent longer than `lease_ttl_ms` under the next epoch without breaking browser sessions; `Mesh.RouteSync` also supports incremental peer sync.
- **Launcher and bare root:** `Mesh.Ingress.Launcher` picks alias, then word ID, then hex ID without overwriting another actor's alias. `GET`/`HEAD /` on the bare sandbox domain redirects statelessly to the launcher without setting cookies.

## Opt-in extensions (`Mesh.OptInSup`)

Each extension below is off by default in [values.yaml](charts/ate-mesh/values.yaml) and starts no workers unless enabled.

- **Rust Envoy dynamic module (`envoySidecar.dynamicModule`):** `Mesh.Ingress.EnvoyControl` replaces `Mesh.StreamProxy` and Envoy terminates streams directly, receiving HMAC-signed grants, leases, and cut commands over a Unix socket. With `fast_path` (default when enabled), control syncs routes, policy, tombstones, public session JWKS, and verified bearer HMACs so warm decisions match `ExtAuthz` across [107 shared conformance fixtures](control/test/support/fast_path_conformance.json). Policy reloads cut only newly denied streams (or all streams without `fast_path`). Warm requests use one shared Envoy token bucket instead of per-IP limits; oversized facts fall back to `ext_authz`. Lease expiry or socket drop cuts all streams; `/readyz` returns `503` without a lease while `/healthz` stays independent. See [envoy-module/README.md](envoy-module/README.md).
- **Programmatic app routes (`wedges.ingress.appRoutes`):** `Mesh.Ingress.AppRoutes` (`POST`/`DELETE /routes/apps` on the internal control Service) lets caller zones in `managed_zones` (`human_operator` disallowed) provision actors with a word route and mandatory `allow_groups`. Updating `allow_groups` bumps the epoch and cuts open streams. `Mesh.RouteSync` hides un-audienced hex routes for managed zones across peers and storage, blocks aliases in managed zones, and requires audit writes (`MESH-12`).
- **Spend metering (`extensions.meter`):** Replay-safe `Reserve` and `Settle` (`MESH-10`) backed by per-broker disk journals (`Outbox` + `Broker`). Overages above an estimate submit a second `Reserve` with `incurred: true` so the meter adapter records completed work without checking admission-only slot or turn limits. External services (such as an LLM broker) admit and settle over `/.mesh/meter/*`; settlements landing on any peer forward to the admitting replica.
- **Specialist pools and rate leases (`extensions.servicePool`, `extensions.rateLease`):** `ServicePool` adds the `service_call` MCP tool for routing asks to specialist worker pools; `RateLease` enforces renewable cluster-wide request and wake rate ceilings in `Mesh.Ingress.WakeGate` separately from finite spend.
- **Application frontends (`extensions.acp`, `extensions.room`):** The [frontend layer](control/lib/mesh_frontends/) shares the Mix release (`Mesh.Frontend.ACP` for user threads and queued prompts; `Mesh.Frontend.Room` for rooms and viewer membership). Both subscribe to `RouteSync` revocations even when ingress is off, keep state in node-local ETS (discarded on restart with no cross-replica sync), and require `allowNonHaMultiReplica` above one replica.

**Why.** Keeping core identity, policy, and sessions decoupled from `OptInSup` lets coordination-only deployments run without Envoy or a database. Separating renewable rate leases from finite spend and terminating streams in a lease-checked proxy keeps multi-hop billing conservative and revocation bounded without runtime abort RPCs ([RFC 1](docs/rfcs/rfc-001-live-session-mesh.md), [RFC 1.1](docs/rfcs/rfc-001.1-elixir-envoy-implementation.md)).

## Decision history

| Decision | Date | Record |
| --- | --- | --- |
| Split RFC 1 (protocol/invariants) and RFC 1.1 (Elixir/Envoy) with fail-closed `ext_authz` default | 2026-12-23 | [RFC 1](docs/rfcs/rfc-001-live-session-mesh.md), [RFC 1.1](docs/rfcs/rfc-001.1-elixir-envoy-implementation.md) |
| Add the opt-in PostgreSQL mailbox store, with an in-memory default (`adapters.mailboxStore`) | 2026-12-28 | [Persistent mailboxes](docs/deploy.md#persistent-mailboxes-and-routes) |
| Add the opt-in Envoy dynamic module in Rust, off by default (`wedges.ingress.envoySidecar.dynamicModule`) | 2026-12-29 | [envoy-module/README.md](envoy-module/README.md) |
| Let a trusted service start apps for named groups through opt-in app routes, off by default (`wedges.ingress.appRoutes`) | 2026-12-29 | [docs/ingress.md](docs/ingress.md) |
| Move the project to `jomcgi-org/ate-mesh`, with releases of signed images and a Helm chart | 2026-12-30 | [Release workflow](.github/workflows/release.yml) |
