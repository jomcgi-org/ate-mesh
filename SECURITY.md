# Security policy

## Reporting vulnerabilities

Report security issues privately through [GitHub Security Advisories](https://github.com/jomcgi-org/ate-mesh/security/advisories/new) on `jomcgi-org/ate-mesh`.
Do not open a public issue. Include the version, the enabled wedges and extensions, and the steps to reproduce the fault.

Only the latest release gets security fixes.

## Trust boundaries

```mermaid
flowchart LR
  subgraph untrusted["Untrusted"]
    Agent["Coding agents"]
    Browser["Browsers"]
    Sandbox["Sandboxes"]
  end
  subgraph trusted["Trusted: holds signing keys"]
    Envoy["Envoy sidecar"]
    Control["Control plane"]
  end
  Agent -->|"credential on /mcp"| Control
  Browser -->|"session cookie or bearer"| Envoy
  Envoy -->|"ext_authz, fail-closed"| Control
  Envoy -->|"mesh credentials removed"| Sandbox
  Control -->|"TLS and bearer token"| Adapters["Adapters"]
```

- **Default deny:** a tenant policy must allow each direction and capability between two zones.
- **Fail closed:** without a valid lease, `ext_authz` answer or audit write (where configured), the mesh refuses the request.
- **Revocation:** a change of policy or route cuts open streams within `cluster.revocationBoundMs`.
- **Adapters:** a live adapter refuses each caller without its bearer token, also with mutual TLS. Plaintext listeners are for local tests.
- **Secrets:** the chart takes Secret names and never puts a credential in the ConfigMap.
- **Local fixtures:** the credentials in `examples/` are public. Do not use them outside loopback.

[RFC 1](docs/rfcs/rfc-001-live-session-mesh.md) defines the invariants `MESH-1` to `MESH-12`. [ARCHITECTURE.md](ARCHITECTURE.md) lists the untrusted input and the credentials of each component.

## Verifying published artifacts

GitHub Actions builds, signs, attests and verifies each `vX.Y.Z` tag before it publishes the GitHub Release.
Each artifact has a keyless `cosign` signature and SLSA build provenance.

| Artifact under `ghcr.io/jomcgi-org/` | Platforms |
| --- | --- |
| `ate-mesh` | `linux/amd64` |
| `ate-mesh-envoy` | `linux/amd64` |
| `ate-mesh-kubernetes-adapter`, `ate-mesh-substrate-adapter`, `ate-mesh-meter-adapter` | `linux/amd64`, `linux/arm64` |
| `charts/ate-mesh`, with the first two images pinned by digest | Helm OCI chart |
| `charts/ate-mesh-substrate-adapter`, with its image pinned by digest | Helm OCI chart |

```bash
gh attestation verify oci://ghcr.io/jomcgi-org/ate-mesh@sha256:<digest> \
  --repo jomcgi-org/ate-mesh

cosign verify \
  --certificate-identity-regexp='^https://github\.com/jomcgi-org/ate-mesh/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer='https://token.actions.githubusercontent.com' \
  ghcr.io/jomcgi-org/ate-mesh@sha256:<digest>
```
