# Deploying and operating ate-mesh

Production setup for the Helm chart, regional TLS and key rotation, PostgreSQL persistence, gRPC adapters, and policy debugging.
For ingress routing and spend APIs, see [docs/ingress.md](ingress.md) and [docs/metering.md](metering.md).

## Inputs

| Input | Source | Purpose |
| --- | --- | --- |
| `MESH_CONFIG` | [Coordination](../examples/coordination.yaml) or [ingress](../examples/ingress.yaml) YAML | Listeners, adapters, limits, and extensions |
| `MESH_POLICY` | [Multi-zone policy](../examples/multi-zone-policy.yaml) | Directed rules and admin zones per tenant |
| `MESH_CREDENTIAL` | Tenant admin runtime credential | Authenticates `mesh explain` |
| `MESH_CONTROL_URL` | Control plane base URL | Resolves live actors for `mesh explain` |
| `x-mesh-authorization` | `Bearer <credential>` on `/mcp` and sandbox requests | Verified via `RuntimeService.VerifyCaller` |
| `MESH_METER_DATA_DIR` | Writable volume per broker pod | Persists the pre-dispatch attempt journal across restarts |
| `cluster.distributionTls.secretName` | Regional Secret (`tls.crt`, `tls.key`, `ca.crt`) | Mutual TLS between BEAM peers in one region |
| `replyKeys.secretName` | Kubernetes Secret (`keys.json`) | Shared signing key ring for reply tokens across replicas |

## Images and local builds

Each release publishes these images to `ghcr.io/jomcgi-org/`, with the tags `vX.Y.Z` and `X.Y.Z`:

| Image | Build from the repository root |
| --- | --- |
| `ate-mesh` | `docker build -t ate-mesh .` |
| `ate-mesh-envoy` | `docker build -t ate-mesh-envoy envoy-module` |
| `ate-mesh-kubernetes-adapter` | `docker build -f examples/Dockerfile --target kubernetes -t ate-mesh-kubernetes-adapter .` |
| `ate-mesh-substrate-adapter` | `docker build -f examples/Dockerfile --target substrate -t ate-mesh-substrate-adapter .` |
| `ate-mesh-meter-adapter` | `docker build -f examples/Dockerfile --target meter -t ate-mesh-meter-adapter .` |

The control plane image holds the release with its Erlang runtime. Without `MESH_CONFIG` it listens on loopback only, so check a local build in the host network (Linux):

```bash
docker run --rm -d --name mesh --network host ate-mesh
curl -fsS --retry 10 --retry-all-errors --retry-delay 1 http://127.0.0.1:4000/healthz
docker stop mesh
```

To work without Docker, install Elixir 1.18, OTP 27 and `protoc` with its well-known protos (`libprotobuf-dev` on Debian). Then run these commands from `control/`:

```bash
mix deps.get && mix test && mix escript.build
```

`mix test` skips the tests whose tools are absent. [ci.yml](../.github/workflows/ci.yml) sets the variables for PostgreSQL, Envoy, the module and the adapters.

Check a change to a chart with Helm and `yq`. With `ADAPTER_BIN`, the second test starts that build of the adapter with the rendered flags:

```bash
helm lint charts/ate-mesh charts/ate-mesh-substrate-adapter
YQ_BIN=yq charts/ate-mesh/chart_test.sh
go build -o /tmp/substrate-adapter ./adapters/substrate
YQ_BIN=yq ADAPTER_BIN=/tmp/substrate-adapter charts/ate-mesh-substrate-adapter/chart_test.sh
```

## Deploy the control plane

The released chart pins the control plane and Envoy images by digest. Add `--version` to select a release.
To install from a clone, replace `oci://ghcr.io/jomcgi-org/charts/ate-mesh` with `./charts/ate-mesh`, and select the images in [values.yaml](../charts/ate-mesh/values.yaml).

Resources get the name `<release>-ate-mesh`. Set `fullnameOverride` to change it. An existing release keeps its StatefulSet only if its name and selector stay the same, so also set `nameOverride` to the old chart name.

### Single replica (dev or small footprint)

```bash
helm upgrade --install mesh oci://ghcr.io/jomcgi-org/charts/ate-mesh --set replicaCount=1
kubectl rollout status statefulset/mesh-ate-mesh
```

With `replicaCount=1`, the chart disables BEAM distribution and omits the PodDisruptionBudget. The in-memory mailbox uses an ephemeral reply key, so pod restarts invalidate outstanding reply tokens unless you set `replyKeys.secretName`.

### Regional deployment (3+ replicas)

The chart defaults to three replicas. Provision the [regional secrets](#regional-secrets-and-key-rotation) before installing or scaling above one replica, then supply `adapters.runtime.endpoint`, adapter secrets, and `policy.tenants` in a values file:

```bash
helm upgrade --install mesh oci://ghcr.io/jomcgi-org/charts/ate-mesh -f my-values.yaml
```

The default policy denies all traffic. NetworkPolicy restricts BEAM distribution ports to release peers, and restricts HTTP to peers and same-namespace pods matching `networkPolicy.httpClientSelector` (by default, label `/mcp` client pods with `session-mesh.io/client: "true"`).

## Regional secrets and key rotation

Run one Helm release per region. Distribution TLS activates automatically at two or more replicas (force it on one replica with `cluster.distributionTls.enabled=true`).

- **With cert-manager:** Set `cluster.distributionTls.autoProvision.enabled=true` to generate a regional CA, peer certificate, and cookie Secret. You can also enable `autoProvision.certManager.enabled` or `autoProvision.cookie.enabled` individually; with either flag enabled, `cookieSecretName` defaults to `<fullname>-dist-cookie`. Helm reuses the generated cookie Secret across upgrades and retains it on uninstall. Because offline GitOps renderers cannot look up an existing cookie Secret, leave cookie auto-generation off in GitOps and supply the cookie separately.
- **Manual TLS:** Put `tls.crt`, `tls.key`, and `ca.crt` in `mesh-dist-tls` with one SPIFFE URI SAN per certificate matching `cluster.dataRegion` (for example, `spiffe://mesh.local/region/eu-west-1/node`). Supply the BEAM cookie in the `cookie` key of the same Secret, or point `cluster.distributionTls.cookieSecretName` (and `cookieSecretKey`, default `cookie`) to a separate Secret.

### Shared reply signing keys

Every replica in a region needs the same `keys.json` in `replyKeys.secretName` (`mesh-reply-keys` by default when distribution is on). Format it as JSON (`{"keys": [{"kid": "v1", "key": "<base64-32B>"}]}`) or one `kid:base64` entry per line, giving each key a unique `kid` and generating 32 random bytes with `openssl rand -base64 32`. You can clear `replyKeys.secretName` only at zero replicas or with distribution disabled.

The first key signs new tokens; all listed keys verify existing ones. Replicas load `keys.json` at startup. To rotate without dropping active reply tokens, finish each rollout before starting the next step:

1. Append the new key after the active key and roll all replicas.
2. Move the new key to the first position and roll all replicas again.
3. Wait at least the longest token lifetime after the final replica restarts.
4. Remove the old key and roll once more.

## Persistent mailboxes and routes

By default, session inboxes and pending asks stay in memory and are lost on replica restart. To persist them:

1. Ensure every replica is running a release that supports `adapters.mailboxStore`.
2. Set `adapters.mailboxStore.backend=postgres`, `adapters.mailboxStore.dsnSecretName`, and `replyKeys.secretName`.

`mailboxStore` accepts the same PostgreSQL DSN options as `routeStore` (SCRAM-SHA-256, `sslmode` values `disable`, `prefer`, `require`, `verify-ca`, `verify-full`, and `sslrootcert` for a private CA) and may target a separate database. If PostgreSQL is unreachable, the control plane refuses messages it cannot persist.

For durable route storage (`disk` or `postgres`), see [docs/ingress.md](ingress.md#readable-and-named-routes).

## Connect gRPC adapters

Start `kubernetes-adapter`, `substrate-adapter`, or `meter-adapter` with `-tls-cert` and `-tls-key` covering the endpoint hostname. Plaintext listeners are for isolated local tests only.

Configure each client under `adapters.runtime`, `adapters.provisioner`, or `adapters.meter`:

- **Server TLS:** Set `endpoint` (`host:port`) and `tlsSecretName` (Secret containing `ca.crt`). The chart mounts it read-only and sets `MESH_*_TLS_CA_FILE`.
- **Mutual TLS:** Pass `-tls-ca` to the adapter server, set `tlsMtls=true`, and include `tls.crt` and `tls.key` in the client Secret.
- **Bearer auth:** Set `authSecretName` (key `authSecretKey`, default `token`) and pass the same token to the adapter via `MESH_ADAPTER_AUTH_TOKEN`. The Kubernetes adapter requires this bearer even when mTLS is enabled. The Substrate adapter accepts mTLS, the bearer or both. Without mTLS, use the bearer only over TLS.

### Kubernetes adapter

`kubernetes-adapter` verifies ServiceAccount tokens and wakes labelled Deployments in one namespace:

```bash
kubernetes-adapter -listen=0.0.0.0:50051 \
  -tls-cert=/etc/adapter/tls.crt -tls-key=/etc/adapter/tls.key \
  -tenant-id=t1 -kube-namespace=sandboxes \
  -kube-api-url=https://kubernetes.default.svc \
  -kube-token-file=/var/run/secrets/kubernetes.io/serviceaccount/token
```

| Flag | Purpose |
| --- | --- |
| `-kube-token-file` | File with the ServiceAccount token. The adapter reads it on each request, so it follows the rotation of a projected token. |
| `-kube-token-env` | Environment variable with a token that does not rotate. Set this flag or `-kube-token-file`. |
| `-kube-ca` | CA bundle (PEM) of the API server. The default is the CA of the pod ServiceAccount if it is present, or else the system roots. |

The ServiceAccount needs `create` on `tokenreviews`, `get` and `list` on `pods`, `get` on `serviceaccounts`, `list` on `services`, and `list` and `patch` on `deployments`.

### Substrate adapter

`substrate-adapter` calls the gRPC control API of [Agent Substrate](https://github.com/kagent-dev/substrate) directly and verifies actor JWTs offline:

```bash
substrate-adapter --listen=0.0.0.0:50051 \
  --tls-cert=/etc/adapter/tls.crt --tls-key=/etc/adapter/tls.key --tls-ca=/etc/adapter/ca.crt \
  --tenant-id=t1 \
  --zone-map='{"dev":"coder"}' \
  --template-map='{"coder":{"atespace":"dev","name":"coder-base"}}' \
  --ate-api-addr=dns:///api.ate-system.svc:443 \
  --ate-api-ca-file=/run/ate/ca.crt \
  --ate-api-tls-cert=/run/ate/credential-bundle.pem --ate-api-tls-key=/run/ate/credential-bundle.pem \
  --router-base-url=https://atenet-router.ate-system.svc \
  --jwt-issuer=https://idp.ate-system.svc --jwt-audience=mesh \
  --jwt-ca-file=/run/ate/ca.crt
```

Without a live setting, the adapter serves the example fixture. One live flag or environment variable selects the live backend, which then requires `--ate-api-addr`, `--router-base-url`, `--tenant-id`, `--zone-map`, `--jwt-issuer` and `--jwt-audience`.

| Flag (environment variable) | Purpose |
| --- | --- |
| `--ate-api-addr` (`ATE_API_ADDR`) | gRPC target of the control API. The connection always uses TLS. |
| `--ate-api-ca-file` (`ATE_API_CA_FILE`), `--ate-api-server-name` (`ATE_API_SERVER_NAME`) | CA bundle and TLS server name of the control API. The defaults are the system roots and the target host. |
| `--ate-api-tls-cert`, `--ate-api-tls-key` | Client certificate, for example a pod certificate of the signer `podidentity.podcert.ate.dev/identity`. Both flags can name one file that holds the key and the chain. |
| `--ate-api-token-file` (`ATE_API_TOKEN_FILE`), `--ate-api-token-env` | ServiceAccount token with the audience `api.ate-system.svc`, as an alternative to the client certificate. The adapter reads the file on each call. `--ate-api-token-env` names a variable with a static token. |
| `--ate-preconditions` | Default `true`: resume and suspend carry the actor version and UID, which needs Substrate v1.1. Substrate v1.0 refuses these fields, so set `false` there. Another client can then change the actor between the last read and the call. |
| `--ate-preview-allowed` | Sends `ate-preview-allowed: true`, which opts in to preview features of the API. |
| `--zone-map` | JSON object of atespace to policy zone. Actors of other atespaces are refused. |
| `--human-admin-zones` | Zones that no actor or service can have. `human_operator` is always one of them. |
| `--template-map` | JSON object of zone to actor template. `EnsureActor` with `<zone>/<name>` creates a missing actor from it. |
| `--egress-policy-map` | JSON object of zone to Substrate `EgressPolicy`. The adapter applies it before each resume of an actor in the atespace of the template. `"rules": []` denies all egress. |
| `--cluster-domain` | Domain that the adapter appends to `.svc` hostnames in egress policies. The default is `cluster.local`. |
| `--resume-retry-timeout` | How long one resume waits for a free worker. The default is `90s`. |
| `--metrics-listen` | Address of an HTTP server for `/metrics` and `/healthz`, for example `0.0.0.0:9090`. The default is empty, which disables it. |
| `--pool-map` | JSON object of atespace to WorkerPool, for example `{"dev":{"namespace":"apps","pool":"web"}}`. Each atespace must be in `--zone-map`. |
| `--wake-demand-ttl` | How long a wake without a worker keeps the demand of its pool. The default is `120s`. Keep it above `--resume-retry-timeout`. |
| `--wake-handoff-grace` | How long a resumed actor keeps the demand of its pool. The default is `45s`. |
| `--wake-demand-metric` | Name of the demand gauge. The default is `mesh_substrate_wake_demand`. `mesh_substrate_compute_samples_total` is reserved. |

The adapter reads its server certificate, client CAs and control API certificates again for each new connection, so their rotation needs no restart.

**Actor JWTs.** The adapter finds the key set through OIDC discovery at `--jwt-issuer` (`ACTOR_JWT_ISSUER`), or reads it from `--jwt-jwks-url` (`ACTOR_JWT_JWKS_URL`). `--jwt-ca-file` (`ACTOR_JWT_CA_FILE`) verifies the key server, and `--jwt-audience` (`ACTOR_JWT_AUDIENCE`) is the audience that actors request. It accepts ES256, ES384, RS256, RS384, RS512, ML-DSA-44, ML-DSA-65 and ML-DSA-87. ML-DSA keys use the `AKP` JWK type of RFC 9964 and need an issuer that publishes them; the built-in issuer of Substrate v1.1 signs with ECDSA or RSA. To require post-quantum signatures from such an issuer, set `--jwt-allowed-algs=ML-DSA-65`.

**Router.** The default `--router-mode=header` returns `--router-base-url` (`ATENET_ROUTER_URL`) for each actor, and the mesh names the actor in a header. Configure the proxy for `atenet-router` as in [Route sandboxes through a shared mTLS router](ingress.md#route-sandboxes-through-a-shared-mtls-router):

```yaml
wedges:
  ingress:
    upstreamTargetHeader: ate-target-actor
    upstreamTls:
      enabled: true
      caTrustBundle: { signerName: servicedns.podcert.ate.dev/identity }
      clientPodCertificate: { enabled: true, signerName: podidentity.podcert.ate.dev/identity }
```

Add the SPIFFE ID of the mesh ServiceAccount, `spiffe://<trust-domain>/ns/<namespace>/sa/<name>`, to `atenetRouter.ingressAllowedSPIFFEIDs` in the Substrate chart. An empty list denies all ingress. `--router-mode=path` instead returns `<router-base-url>/actors/<actor-uid>` for a router that reads the path.

**Service callers.** `--service-callers` maps `<namespace>/<serviceaccount>` to a zone for pods that are not actors. It needs `--service-token-audience`, `--kube-tokenreview-url`, `--kube-ca` and `--kube-bearer-file`, and that Kubernetes identity needs `create` on `tokenreviews`.

**Wake demand.** A suspended actor uses no worker, so a pool that scaled to zero needs a signal to start one. With `--metrics-listen` and `--pool-map`, the adapter exports a gauge of the actors in each pool that wait for a worker or got one a moment ago:

```text
mesh_substrate_wake_demand{pool_namespace="apps",pool="web",source="pending"} 1
```

Idle pools report `0`, so an autoscaler always finds the series. The labels never name an actor. Each adapter replica reports only its own wakes, so summing across replicas is an approximation that can double-count an actor if retries land on multiple replicas during the demand TTL or handoff grace window. The listener has no TLS or authentication: permit only the metrics scraper and the kubelet to reach it.

**Compute samples.** `--meter-endpoint` names the TLS meter for compute usage. The adapter sends it the JSON samples on stdin and the usage from [cgroup collectors](#collect-sandbox-cpu-and-memory).

| Flag (environment variable) | Purpose |
| --- | --- |
| `--meter-endpoint` | gRPC target of the meter (`host:port`). The connection always uses TLS 1.3. |
| `--meter-auth-token-file` | File with the bearer token, for example a projected ServiceAccount token. The adapter reads it on each call. It has precedence over `MESH_METER_AUTH_TOKEN`, and no call leaves while the file is absent or empty. |
| (`MESH_METER_AUTH_TOKEN`) | Static bearer token. Set it or `--meter-auth-token-file`. |
| `--meter-tls-ca`, `--meter-tls-server-name` | CA bundle and TLS server name of the meter. The defaults are the system roots and the target host. |
| `--meter-tls-cert`, `--meter-tls-key` | Optional client certificate for a meter with mutual TLS. |

### Install the Substrate adapter with Helm

The released chart `ate-mesh-substrate-adapter` runs the adapter, and optionally the [cgroup collector](#collect-sandbox-cpu-and-memory) on each node. One digest pins the image of both. Put your settings in a values file:

```yaml
tenantId: t1
tls: { serverSecretName: adapter-tls } # tls.crt, tls.key and ca.crt
zoneMap: { dev: coder }
templateMap: { coder: { atespace: dev, name: coder-base } }
# Optional: compute usage of the sandboxes.
meter: { enabled: true, endpoint: "meter.mesh.svc:50052" }
computeIngest:
  enabled: true
  callers: [mesh/adapter-ate-mesh-substrate-adapter-cgroup-collector]
cgroupCollector:
  enabled: true
  ingestTrustBundleName: adapter-ca # or ingestCaSecretName
```

```bash
helm upgrade --install adapter oci://ghcr.io/jomcgi-org/charts/ate-mesh-substrate-adapter \
  --namespace mesh -f adapter-values.yaml
```

- **Names:** the resources get the name `<release>-ate-mesh-substrate-adapter`. Keep the existing Helm release name (`app.kubernetes.io/instance`) and set `nameOverride` and `fullnameOverride` to preserve the names and selectors of an existing Deployment. `cgroupCollector.name` does the same for an existing DaemonSet, whose only selector label must be `app.kubernetes.io/name`.
- **Callers:** the adapter requires client certificates that `ca.crt` of `tls.serverSecretName` signed. `authSecretName` adds a bearer token, which is required with `tls.clientCaEnabled=false`.
- **Substrate CA:** the defaults select the ClusterTrustBundles of `servicedns.podcert.ate.dev/identity`. Set `ate.caTrustBundle.name` for one bundle, or `ate.caSecretName` for a Secret with `ca.crt`.
- **Meter CA:** the default is `ca.crt` of `tls.serverSecretName`. Set `meter.caTrustBundleName` or `meter.caSecretName` for another CA.
- **Collector:** list its ServiceAccount in `computeIngest.callers`. `cgroupCollector.namespace` can select another namespace, in which the image pull Secrets and `ingestCaSecretName` must exist. To run only the collector, set `adapter.enabled=false` and `cgroupCollector.ingestUrl`. The namespace must permit `hostPath` volumes.

With `serviceCallers` or `computeIngest`, the ServiceAccount of the adapter must create TokenReviews. The chart does not grant this cluster-wide permission:

```bash
kubectl create clusterrolebinding adapter-tokenreview --clusterrole=system:auth-delegator \
  --serviceaccount=mesh:adapter-ate-mesh-substrate-adapter
```

[values.yaml](../charts/ate-mesh-substrate-adapter/values.yaml) describes all settings.

### Collect sandbox CPU and memory

The Substrate adapter image also holds a node collector. Run it as a DaemonSet with `--mode=cgroup-collector`, for example with `cgroupCollector.enabled` of the [Helm chart](#install-the-substrate-adapter-with-helm). It reads the cgroup counters of each gVisor sandbox on its node and sends them to `--compute-ingest-listen` of the Substrate adapter, which attributes them to an activation:

```mermaid
flowchart LR
  Leaf["Host cgroup v2 leaf<br/>actor-uid-_sandbox"] -->|"read-only"| Collector["cgroup-collector<br/>(each node)"]
  Collector -->|"HTTPS + node-bound token"| Ingest["substrate-adapter<br/>compute ingest"]
  Ingest -->|"TokenReview"| Kube["Kubernetes API"]
  Ingest -->|"GetActor: running, same pod and node?"| ATE["Substrate API"]
  Ingest -->|"EmitUsage (InfraUsage)"| Meter["Meter adapter"]
```

The sandbox never reports its own usage. A failure of the collector, the ingest or the meter does not affect the Runtime and Provisioner RPCs. See [Observing infrastructure usage](metering.md#observing-infrastructure-usage) for the meaning of each unit.

**Ingest.** Add these flags to a live `substrate-adapter`. The listener needs `--meter-endpoint`, TLS and at least one way to authenticate a collector:

```bash
substrate-adapter ... \
  --meter-endpoint=meter.example:50052 --meter-tls-ca=/run/meter/ca.crt \
  --meter-auth-token-file=/var/run/secrets/mesh-meter/token \
  --compute-ingest-listen=0.0.0.0:8443 \
  --compute-ingest-tls-cert=/etc/ingest/tls.crt --compute-ingest-tls-key=/etc/ingest/tls.key \
  --collector-callers=monitoring/mesh-cgroup-collector --collector-token-audience=mesh-compute-ingest \
  --kube-tokenreview-url=https://kubernetes.default.svc/apis/authentication.k8s.io/v1/tokenreviews \
  --kube-ca=/var/run/secrets/kubernetes.io/serviceaccount/ca.crt \
  --kube-bearer-file=/var/run/secrets/kubernetes.io/serviceaccount/token
```

| Flag (environment variable) | Purpose |
| --- | --- |
| `--compute-ingest-listen` | Address of the HTTPS server for `POST /v1/compute-samples` and `GET /healthz`. The default is empty, which disables it. |
| `--compute-ingest-tls-cert`, `--compute-ingest-tls-key` | Server certificate. The adapter reads it again for each new connection. |
| `--compute-ingest-tls-ca` | Requires a client certificate that this CA bundle signed, also for `/healthz`. |
| `--collector-callers`, `--collector-token-audience` | Comma-separated `<namespace>/<serviceaccount>` list of collectors, and the audience of their tokens. The `--kube-*` flags of the service callers apply. |
| `--collector-auth-token` (`MESH_COLLECTOR_AUTH_TOKEN`) | Static bearer token for a deployment without Kubernetes. |

Prefer `--collector-callers` on Kubernetes. Each token must name its node (`authentication.kubernetes.io/node-name`). Kubernetes 1.30 and later add this claim to projected pod tokens by default. The ingest answers `401` to a token without this claim and rejects each sample of another node. A static token or a client certificate does not bind a collector to its node. `--allow-insecure-local` permits a listener without TLS or authentication on a loopback address only.

One request holds at most 256 samples and 1 MiB. With `--metrics-listen`, the adapter counts the samples in `mesh_substrate_compute_samples_total`:

| `result` | Meaning |
| --- | --- |
| `accepted` | The meter has the usage. |
| `ambiguous` | The live actor does not prove which activation the leaf belongs to: it does not run, runs in another pod or on another node, is unknown, or the leaf already ended. A few samples at each start or stop of an actor are normal. |
| `rejected` | The sample is malformed, comes from another node than its token, or has a time more than one minute in the future. |
| `error` | Substrate or the meter did not answer. The next sample carries the same counters. |

Send all collectors to one adapter replica. The ingest keeps the memory and wall clock totals of each leaf in memory, so two replicas would each see a part.

**Collector.** Mount the cgroup v2 tree of the host read-only. The default `/sys/fs/cgroup` of a container shows only its own cgroup:

```yaml
containers:
  - name: collector
    image: ghcr.io/jomcgi-org/ate-mesh-substrate-adapter:<version>
    args:
      - --mode=cgroup-collector
      - --cgroup-root=/host/cgroup
      - --ingest-url=https://substrate-adapter.mesh.svc:8443
      - --ingest-tls-ca=/etc/ingest-ca/ca.crt
      - --ingest-token-file=/var/run/secrets/mesh-ingest/token
    env:
      - { name: NODE_NAME, valueFrom: { fieldRef: { fieldPath: spec.nodeName } } }
    securityContext: { readOnlyRootFilesystem: true, allowPrivilegeEscalation: false, capabilities: { drop: [ALL] } }
    volumeMounts:
      - { name: cgroup, mountPath: /host/cgroup, readOnly: true }
      - { name: ingest-token, mountPath: /var/run/secrets/mesh-ingest, readOnly: true }
      - { name: ingest-ca, mountPath: /etc/ingest-ca, readOnly: true }
volumes:
  - { name: cgroup, hostPath: { path: /sys/fs/cgroup, type: Directory } }
  - { name: ingest-token, projected: { sources: [{ serviceAccountToken: { audience: mesh-compute-ingest, path: token } }] } }
  - { name: ingest-ca, configMap: { name: mesh-ingest-ca } }
```

| Flag (environment variable) | Purpose |
| --- | --- |
| `--cgroup-root` | Cgroup v2 tree of the host. The default is `/sys/fs/cgroup`. The kubelet must use the systemd cgroup driver (`kubepods.slice`). |
| `--collect-interval` | Time between two scans. The default is `15s`. Keep it below `60s`, because one sample adds at most 60 seconds of memory and wall clock time. |
| `--node-name` (`NODE_NAME`) | Name of the node. It must equal the node of the collector token. |
| `--ingest-url` | HTTPS URL of the ingest. Without a path, the collector uses `/v1/compute-samples`. |
| `--ingest-tls-ca` | CA bundle of the ingest, read again for each new connection. |
| `--ingest-token-file` | Projected ServiceAccount token, read on each push. |
| `--ingest-auth-token` (`MESH_COLLECTOR_AUTH_TOKEN`) | Static bearer token, as an alternative to the file. |
| `--ingest-tls-cert`, `--ingest-tls-key` | Client certificate for an ingest with `--compute-ingest-tls-ca`. |

When a leaf has no `memory.current` or `memory.stat`, the collector logs one warning and sends only its CPU time.

The collector needs no Kubernetes permissions. While the ingest is down, it keeps at most 4096 samples and drops the oldest.

### Meter adapter

`meter-adapter` can export the raw infrastructure usage of its ledger to Prometheus. See [Observing infrastructure usage](metering.md#observing-infrastructure-usage) for the metrics.

| Flag | Purpose |
| --- | --- |
| `--metrics-listen` | Address of an HTTP server for `/metrics` and `/healthz`, for example `0.0.0.0:9090`. The default is empty, which disables it. |
| `--infra-pool-classes` | Comma-separated pool classes that can be a `pool_class` label, for example `small,large`. Do not add spaces. The names `unknown` and `unspecified` are reserved. |

The metrics listener has no TLS or authentication: permit only the metrics scraper and the kubelet to reach it.

### Per-pod projected tokens for meter holders

When the meter binds each reservation to a single broker pod, set `adapters.meter.projectedTokenAudience` (for example, `session-mesh-meter`). Kubernetes projects a distinct, short-lived ServiceAccount token into each replica at `/var/run/secrets/mesh-meter/token` and rotates it before expiry.

The broker reads `MESH_METER_AUTH_TOKEN_FILE` on every RPC (taking precedence over `authSecretName`) and fails closed if the file is missing or empty. A custom `MeterService` can check this token with the Kubernetes `TokenReview` API and bind each caller to its `authentication.kubernetes.io/pod-name`. The included `meter-adapter` uses a single shared bearer token.

## Optional frontends

Enable `extensions.acp.enabled` for user ACP threads or `extensions.room.enabled` for multiplayer room events. Both keep state in local node ETS with no cross-replica sync or failover. Run them on one replica, or explicitly acknowledge non-HA behavior above one replica by setting `extensions.acp.allowNonHaMultiReplica=true` or `extensions.room.allowNonHaMultiReplica=true`.

## Debug policy with `mesh explain`

Export a tenant admin credential in `MESH_CREDENTIAL` and run the CLI from `control/`. Set `MESH_CONTROL_URL` (HTTPS or loopback HTTP, without `/explain`) to resolve live actors against the running cluster via `POST /explain`:

```bash
./mesh explain --tenant t1 alice bob
./mesh explain --tenant t1 --zone coder reviewer
```

Prefix a runtime route ID with `route:`. Pass `--zone` to evaluate literal zone names. Unsetting `MESH_CONTROL_URL` evaluates locally from `MESH_CONFIG` and `MESH_POLICY` without access to live session state.

## Migrate an existing Compose volume

Docker Compose only initializes the `mesh` database password when creating a new volume. If you reuse an existing volume, set `MESH_DEV_PG_PASS` to the current `mesh` password and export `MESH_DEV_METER_TOKEN`.

If an older volume lacks a SCRAM password, connect as a database admin before upgrading Compose, run `SET password_encryption = 'scram-sha-256';` followed by `\password mesh`, and enter `MESH_DEV_PG_PASS`.

## Troubleshooting

| Symptom | Cause | Fix |
| --- | --- | --- |
| Local sandbox hostname does not resolve | System resolver does not handle wildcard `*.localhost` | Pass `--resolve dev-00000000000000000000000000000001.apps.localhost:8080:127.0.0.1` to `curl` |
| `/mcp` returns HTTP 401 | Missing or expired mesh credential | Send `x-mesh-authorization: Bearer <token>`; recreate the local runtime fixture after its 2-day expiry |
| Policy reload or `explain` returns `audit_unavailable` | Audit sink is down (fail-closed per `MESH-12`) | Restore the audit sink and retry |
| `/mcp` returns HTTP 429 | Session, payload, or mailbox ceiling hit | Drain inbox messages with `ack` or raise the limit in `limits` |
| `/readyz` returns 503 with `dynamicModule.enabled=true` | Envoy module has not acquired a control-plane lease | Check Envoy sidecar logs and `/run/mesh-envoy/control.sock` permissions |
