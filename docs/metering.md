# Spend metering and attribution

Enforce replay-safe LLM budgets across multi-agent hops via HTTP `admit`/`settle`, stream-bound ingress charge handles, and `charge_token` JWTs.

## Metering calls from an external service

A service that dials LLM providers directly (such as an LLM broker) can meter each call through the mesh control plane without using the MCP session API. It reserves an estimate before calling the provider and settles actual usage afterward.

```mermaid
sequenceDiagram
  participant Caller as External Service
  participant A as Replica A (Owner)
  participant B as Replica B
  participant Meter as Meter Adapter
  Caller->>A: POST /.mesh/meter/admit
  A->>Meter: Reserve budget + write journal
  A-->>Caller: 200 {handle}
  Caller->>Caller: Call LLM provider
  Caller->>B: POST /.mesh/meter/settle (handle, actual_units)
  B->>A: Forward settlement to handle owner
  A->>Meter: Settle final usage
```

### Setup and flow

1. Enable `extensions.meter.enabled` and add the service's zone to `extensions.meter.chargeTokenMintZones` (empty denies all callers).
2. Send `POST /.mesh/meter/admit` with the service's runtime credential in either `Authorization: Bearer` or `x-mesh-authorization` (not both).
3. Dial the LLM provider only after receiving HTTP `200` and saving the returned `handle`.
4. Send `POST /.mesh/meter/settle` with the `handle` and measured usage.

**Admit request:**

```json
{
  "subjects": [{ "kind": "tenant", "id": "example" }],
  "unit_kind": "provider_cash_exposure",
  "estimated_units": 50000,
  "request_id": "call-1",
  "actor_uid": "uid-1",
  "activation_id": "uid-1",
  "session_id": "session-1",
  "trace_id": "trace-1",
  "cost_basis": { "model": "model-1", "credential_source": "provider-1" },
  "ttl_seconds": 3600
}
```

**Settle request:**

```json
{
  "handle": "...",
  "actual_units": 41000,
  "uncertain": false,
  "tokens": { "input_tokens": 900, "output_tokens": 200, "cached_tokens": 0, "reasoning_tokens": 0 }
}
```

### Settlement semantics

| Settlement input | Accounting result |
| --- | --- |
| `actual_units <= estimated_units` | Debits `actual_units` and releases the remainder back to the budget. |
| `actual_units > estimated_units` | Debits the estimate, then submits a second `Reserve` with `incurred: true` for the overage so ledgers record completed spend without rejecting on admission-only limits. The owning replica's journal retains the overage until confirmed. |
| `uncertain: true` | Holds the full estimate as uncertain spend. |
| Neither `actual_units` nor `uncertain` | Releases the full hold (use when the call never reached the provider). |

### Status codes and idempotency

| Status | Meaning |
| --- | --- |
| `402` | Budget exceeded: `{"allowed": false, "reason": "budget_exceeded"}`. |
| `404` | No connected replica holds the attempt. |
| `409` | Idempotency key reused with a different payload, or attempt already settled differently. |
| `503` | Meter adapter or owning replica unavailable. Safe to retry with the same request. |

Both `admit` and `settle` are idempotent, keyed by `idempotency_key` (falling back to `request_id`). If a caller loses the `admit` response, it can settle using `idempotency_key` instead of `handle`. `ttl_seconds` is optional (`5` to `3600`) and must outlast the provider call. The public Envoy listener returns `404` for all `/.mesh/meter/*` paths.

## Charging the user of an open ingress stream

When a sandboxed app makes a model call on behalf of a browser user through a relay service, charge handles prevent either the app or the relay from forging who pays.

```mermaid
sequenceDiagram
  participant User as Browser User
  participant Proxy as Ingress Proxy
  participant App as Sandbox App
  participant Relay as Relay Service
  participant Control as Control Service (internal)
  User->>Proxy: Authorized request
  Proxy->>App: Forward + x-mesh-charge-handle
  App->>Relay: Model call + x-mesh-charge-handle
  Relay->>Control: POST /.mesh/meter/admit (charge_handle, actor_uid)
  Control-->>Relay: Admission bound to stream user
```

1. Add the relay service's zone to `extensions.meter.chargeHandleAdmitZones` (empty by default).
2. Have the relay verify the calling sandbox's runtime identity and set `actor_uid` to that verified UID.
3. Call `POST /.mesh/meter/admit` passing `charge_handle` in place of `subjects`.

The control plane derives the billing subjects directly from the live stream: tenant, atespace and actor (parsed from `runtime_ref` formatted as `atespace/actor`), user, and actor UID. `Mesh.Meter.Service.user_id/1` hashes every user ID to `h_` plus 32 characters so literal user IDs never reach the ledger.

| Status | Meaning |
| --- | --- |
| `400` | Malformed `charge_handle`, or both `charge_handle` and `subjects` were supplied. |
| `403` `invalid_charge_handle` | No open stream matches the handle, or its tenant or `actor_uid` does not match. |
| `403` `forbidden` | Caller in a `chargeHandleAdmitZones` zone omitted `charge_handle`. |

A charge handle expires as soon as its stream closes, is revoked, or loses its lease or credential; settling an already-admitted attempt does not require the stream to stay open. Zones in `chargeHandleAdmitZones` cannot mint `charge_token` JWTs. Their attempts remain isolated from `chargeTokenMintZones` attempts, and neither zone can settle the other's attempts.

## Minting charge tokens for external brokers

Services with their own gRPC meter client can mint a signed `mesh-charge+jwt` token and call `MeterService.Reserve` directly.

1. Enable `extensions.meter.enabled` and list the caller's zone in `extensions.meter.chargeTokenMintZones`.
2. Send `POST /.mesh/meter/charge-token` with the service's runtime credential in either `Authorization: Bearer` or `x-mesh-authorization` (not both).
3. Attach the returned `charge_token` as `x-mesh-charge-token` gRPC metadata on `Reserve`.

```json
{
  "subjects": [{ "kind": "tenant", "id": "example" }],
  "limits": [{ "unit_kind": "provider_cash_exposure", "max_units": 50000 }],
  "actor_uid": "uid-1",
  "activation_id": "uid-1",
  "session_id": "session-1",
  "request_id": "call-1",
  "trace_id": "trace-1",
  "ttl_seconds": 60
}
```

The response returns `charge_token`, `jti`, and `expires_at` (Unix seconds). `ttl_seconds` accepts `5` to `3600`. The control plane stamps the verified caller's tenant and sets `workload_asserted: false`. Because the caller supplies the remaining attribution fields, restrict `chargeTokenMintZones` to trusted infrastructure services. The public listener returns `404` for this path.

## Persisting ledger and outbox state

1. Start `meter-adapter` with TLS/auth flags (see [docs/deploy.md](deploy.md#connect-grpc-adapters)), `-listen=:50052`, and `-postgres-dsn`. Without `-postgres-dsn`, the adapter stores ledger state in memory.
2. Set `adapters.meter.endpoint` and enable `extensions.meter.enabled`.
3. Leave `extensions.meter.outbox.persistent=true` so each broker replica keeps its pre-dispatch journal on a dedicated PVC.

`meter-adapter` creates its ledger schema automatically at startup. Under Docker Compose ([examples/docker-compose.yml](../examples/docker-compose.yml)), PostgreSQL and the broker journal live in separate named volumes (`docker compose -f examples/docker-compose.yml down` stops containers without deleting them).

## Observing infrastructure usage

Runtime adapters report `InfraUsage` events with cumulative counters for each activation. `meter-adapter` keeps the maximum of each counter and the snapshot size at the latest `wall_sec`. This usage is for observation only: it has no price and debits no account.

The Substrate adapter can measure this usage from the host cgroups of each gVisor sandbox. See [Collect sandbox CPU and memory](deploy.md#collect-sandbox-cpu-and-memory) for the setup.

| `InfraUsage` field | Source with the cgroup collector |
| --- | --- |
| `cpu_ms` | `usage_usec` of `cpu.stat`, cumulative since the start of the sandbox. |
| `memory_mib_sec` | Estimate: the sum of each working set reading times the seconds since the previous reading. The working set is `memory.current` minus `inactive_file` of `memory.stat`, and never below zero. A peak between two readings is not in it. A reading without these files adds only CPU time and `wall_sec`. |
| `wall_sec` | Seconds between the first and the last reading. |
| `memory_peak_mib` | `memory.peak`: the highest total memory of the sandbox, with page cache, rounded up to a full MiB. The field is absent when the kernel has no numeric `memory.peak`, and `0` is a measured value. |
| `pool_class` | WorkerPool of the worker that runs the activation (`WorkerAssignment.worker_pool`). Without it, the WorkerPool of the atespace in `--pool-map`, or else the zone. |

The events have the subjects tenant, atespace and zone. They have no session or user, because the host cannot know them.

These rules make the values low rather than wrong:

- The adapter binds a cgroup leaf to an activation once, while the actor runs in the same pod on the node of the collector. Usage of a suspended activation never counts for the next one. A sandbox that starts and ends between two scans is not measured.
- One reading adds at most 60 seconds, so an outage of the collector does not count the last memory value for longer.
- After a restart of the adapter, `memory_mib_sec` and `wall_sec` of a running activation start again from zero. The meter keeps the previous maximum, so they increase again only above it. `cpu_ms` is not affected.

Set `--metrics-listen` on `meter-adapter` to export counters, and list the pool classes that can become labels in `--infra-pool-classes`:

| Metric | Unit |
| --- | --- |
| `mesh_meter_infra_cpu_ms_total` | CPU milliseconds |
| `mesh_meter_infra_memory_mib_seconds_total` | MiB seconds of working set memory |
| `mesh_meter_infra_wall_seconds_total` | Wall clock seconds |
| `mesh_meter_infra_egress_bytes_total` | Egress bytes |

`pool_class` is the only label (`MESH-11`). A class that is not on the list counts as `unknown`, and an event without a class counts as `unspecified`. Every series starts at `0`.

Each adapter process counts only the usage that it committed since its start, and a replayed event adds nothing. Sum `rate()` or `increase()` over all replicas. After an upgrade from a ledger without these rollups, the first event of a running activation adds its earlier memory, wall clock and egress usage once.
