#!/usr/bin/env bash
# Lint the chart and check its renders. HELM_BIN selects Helm. With YQ_BIN
# (mikefarah/yq), it also checks the parsed manifests and the digest stamping. With
# ADAPTER_BIN too, it starts that build of adapters/substrate with the rendered flags.
set -euo pipefail
trap 'echo "chart_test.sh failed at line $LINENO" >&2' ERR

helm=${HELM_BIN:-helm}
chart=$(cd "$(dirname "${CHART_YAML:-$0}")" && pwd)
repo=$(cd "$chart/../.." && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
"$helm" lint "$chart"

render() { "$helm" template test "$chart" --namespace mesh "$@"; }

expect_failure() {
	local message=$1 output
	shift
	if output=$(render "$@" 2>&1) || [[ $output != *"$message"* ]]; then
		echo "Expected Helm to reject $* with '$message', got: $output" >&2
		exit 1
	fi
}

refute() {
	if grep -En -- "$1" <<<"$2" >&2; then
		echo "The chart must not render $1" >&2
		exit 1
	fi
}

# Each rendered flag must exist in the adapter, and no container may repeat one.
check_flags() {
	local flags flag
	flags=$(sed -n 's/^ *- "--\([a-z-]*\)=.*"$/\1/p' <<<"$1")
	[[ -n $flags && -z $(sort <<<"$flags" | uniq -d) ]]
	[[ $(wc -l <<<"$flags") == "$(grep -c -- '^ *- "\?--' <<<"$1")" ]]
	while read -r flag; do
		if ! grep -Fq "\"$flag\", " "$repo"/adapters/substrate/{main,compute_ingest,cgroup_collector}.go; then
			echo "The adapter has no flag --$flag" >&2
			exit 1
		fi
	done <<<"$flags"
}

# With yq, evaluate an expression on the pod spec of a workload.
check_pod() {
	[[ -n ${YQ_BIN:-} ]] || return 0
	if ! KIND=$2 "$YQ_BIN" -e "select(.kind == strenv(KIND)) | .spec.template.spec | ($3)" <<<"$1" >/dev/null; then
		echo "The $2 does not match: $3" >&2
		exit 1
	fi
}

check_manifest() {
	local manifest=$1 pods
	check_flags "$manifest"
	pods=$(grep -Ec '^kind: (Deployment|DaemonSet)$' <<<"$manifest")
	for line in 'automountServiceAccountToken: false' 'enableServiceLinks: false' 'runAsNonRoot: true' \
		'runAsUser: 65532' 'runAsGroup: 65532' 'type: RuntimeDefault' 'allowPrivilegeEscalation: false' \
		'readOnlyRootFilesystem: true' '- ALL'; do
		[[ $(grep -Ec "^ {4,}$line\$" <<<"$manifest") == "$pods" ]]
	done
	# Use cluster-relative names, and stay inside the cluster.
	[[ $manifest != *'.svc.cluster.local'* ]]
	refute '^ *(type: (NodePort|LoadBalancer)|externalIPs:|hostPort:|hostNetwork:|privileged:)' "$manifest"
	# Only standard Kubernetes kinds.
	[[ -z $(grep '^kind: ' <<<"$manifest" | sed -E '/^kind: (ServiceAccount|Service|Deployment|DaemonSet)$/d') ]]
}

# Start the adapter build with the rendered flags. Only the ports and the paths of the
# mounted files change. It must reach the given log line.
check_start() {
	[[ -n ${YQ_BIN:-} && -n ${ADAPTER_BIN:-} ]] || return 0
	local manifest=$1 kind=$2 want=$3 files=$tmp/files args pid dir
	if [[ ! -d $files ]]; then
		for dir in etc/substrate-adapter/{tls,meter-ca} var/run/secrets/{ate-ca,kube-api,ingest}; do
			mkdir -p "$files/$dir"
		done
		openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 1 \
			-subj /CN=test -keyout "$files/etc/substrate-adapter/tls/tls.key" \
			-out "$files/etc/substrate-adapter/tls/tls.crt" 2>/dev/null
		for dir in etc/substrate-adapter/{tls,meter-ca} var/run/secrets/{ate-ca,kube-api,ingest}; do
			cp "$files/etc/substrate-adapter/tls/tls.crt" "$files/$dir/ca.crt"
		done
	fi
	mapfile -t args < <(KIND=$kind "$YQ_BIN" -r \
		'select(.kind == strenv(KIND)) | .spec.template.spec.containers[0].args[]' <<<"$manifest" |
		sed -E "s,=(/etc/substrate-adapter|/var/run/secrets)/,=$files\1/,; s,^(--[a-z-]*listen)=:[0-9]+\$,\1=127.0.0.1:0,")
	[[ ${#args[@]} -gt 3 ]]
	env -i NODE_NAME=node "$ADAPTER_BIN" "${args[@]}" >"$tmp/log" 2>&1 &
	pid=$!
	for _ in {1..100}; do
		if grep -Fq "$want" "$tmp/log" || ! kill -0 "$pid" 2>/dev/null; then
			break
		fi
		sleep 0.1
	done
	kill "$pid" 2>/dev/null || true
	wait "$pid" || true
	if ! grep -Fq "$want" "$tmp/log"; then
		echo "The adapter did not start with the flags of the $kind:" >&2
		cat "$tmp/log" >&2
		exit 1
	fi
}

# The defaults need only a zone map.
expect_failure 'zoneMap must map at least one atespace'
zones=(--set zoneMap.dev=coder)
defaults=$(render "${zones[@]}")
check_manifest "$defaults"
check_start "$defaults" Deployment 'READY '
[[ $(grep -c '^kind: ' <<<"$defaults") == 3 && $defaults != *'kind: DaemonSet'* ]]
[[ $(grep -Fxc '  name: test-ate-mesh-substrate-adapter' <<<"$defaults") == 3 ]]
[[ $(grep -Fxc '  namespace: mesh' <<<"$defaults") == 3 ]]
[[ $defaults == *'app.kubernetes.io/name: ate-mesh-substrate-adapter'* ]]
[[ $defaults == *'image: "ghcr.io/jomcgi-org/ate-mesh-substrate-adapter:0.1.0"'* ]]
[[ $defaults == *'secretName: "ate-mesh-substrate-adapter-tls"'* && $defaults == *'replicas: 1'* ]]
for arg in listen=:50051 metrics-listen=:9090 tls-cert=/etc/substrate-adapter/tls/tls.crt \
	tls-key=/etc/substrate-adapter/tls/tls.key tls-ca=/etc/substrate-adapter/tls/ca.crt \
	tenant-id=default human-admin-zones=human_operator ate-api-addr=dns:///api.ate-system.svc:443 \
	ate-api-server-name=api.ate-system.svc ate-api-ca-file=/var/run/secrets/ate-ca/ca.crt \
	ate-api-token-file=/var/run/secrets/ate/token router-base-url=https://atenet-router.ate-system.svc:443 \
	router-mode=header jwt-issuer=https://idp.ate-system.svc jwt-audience=session-mesh \
	jwt-ca-file=/var/run/secrets/ate-ca/ca.crt 'zone-map={\"dev\":\"coder\"}'; do
	grep -Fq -- "- \"--$arg\"" <<<"$defaults"
done
[[ $(grep -c -- '^ *- "--' <<<"$defaults") == 17 ]]
for absent in imagePullSecrets: env: nodeSelector: tolerations: affinity: annotations: \
	kube-api meter ingest MESH_ADAPTER_AUTH_TOKEN; do
	[[ $defaults != *"$absent"* ]]
done
check_pod "$defaults" Deployment '
	(.containers | length) == 1 and .containers[0].readinessProbe.tcpSocket.port == "grpc" and
	.containers[0].livenessProbe.tcpSocket.port == "grpc" and
	.securityContext.fsGroup == 65532 and .containers[0].resources.limits.memory == "256Mi" and
	([.containers[0].volumeMounts[].name] | join(",")) == ([.volumes[].name] | join(",")) and
	(.volumes[] | select(.name == "ate-token") | .projected.sources[0].serviceAccountToken |
		(.audience == "api.ate-system.svc" and .expirationSeconds == 3600 and .path == "token")) and
	(.volumes[] | select(.name == "ate-ca") | .projected.sources[0].clusterTrustBundle |
		(.signerName == "servicedns.podcert.ate.dev/identity" and .path == "ca.crt" and
		.labelSelector.matchLabels."podcert.ate.dev/canarying" == "live" and (has("name") | not)))'

# An empty image tag needs a digest, which replaces the tag.
digest=$(printf 'sha256:%064d' 0)
expect_failure 'image.digest or image.tag is required' "${zones[@]}" --set-string image.tag=

# A release with every feature. The overrides keep the names and selectors of older
# manifests, which cannot change in place.
cat >"$tmp/full.yaml" <<'EOF'
nameOverride: bridge
fullnameOverride: bridge
image: { repository: example.org/adapter }
imagePullSecrets: [{ name: registry-pull }]
metrics: { wakeDemandMetric: pool_demand, wakeDemandTtl: 150s, wakeHandoffGrace: 30s }
tls: { serverSecretName: bridge-tls }
tenantId: acme
clusterDomain: example.internal
resumeRetryTimeout: 60s
ate:
  previewAllowed: true
  routerMode: path
  jwtJwksUrl: https://idp.example.org/jwks
  jwtAllowedAlgs: [ML-DSA-65, ES256]
zoneMap: { dev: coder, apps: app }
poolMap: { apps: { namespace: apps-ns, pool: web } }
serviceCallers:
  enabled: true
  callers: { clients/api: backend }
templateMap: { app: { atespace: apps, name: app-base }, coder: { atespace: dev, name: coder-base } }
egressPolicyMap:
  coder: { rules: [] }
  app:
    rules:
      - http:
          hostnames: [state.apps-ns.svc]
          ports: { numbers: [8080] }
          effects:
            replaceHeaders:
              - header: authorization
                prefix: "Bearer "
                actorJwt: { audiences: [state], expirationSeconds: 900 }
meter: { enabled: true, endpoint: "meter.mesh.svc:50052" }
computeIngest: { enabled: true, callers: [nodes/node-usage] }
nodeSelector: { disk: ssd }
tolerations: [{ key: adapter, operator: Exists }]
affinity: { nodeAffinity: {} }
podAnnotations: { example.org/pod: adapter }
cgroupCollector:
  enabled: true
  name: node-usage
  namespace: nodes
  serviceAccountAnnotations: { example.org/order: "-1" }
  daemonSetAnnotations: { example.org/order: "2" }
  ingestTrustBundleName: bridge-ca
  nodeSelector: { sandboxes: "true" }
  tolerations: [{ operator: Exists }]
  podAnnotations: { example.org/pod: collector }
EOF
full=$("$helm" template bridge "$chart" --namespace mesh -f "$tmp/full.yaml" --set-string "image.digest=$digest")
check_manifest "$full"
check_start "$full" Deployment 'READY '
check_start "$full" DaemonSet 'collecting sandbox cgroups'
[[ $(grep -c '^kind: ' <<<"$full") == 5 && $full != *'ate-mesh-substrate-adapter'$'\n'* ]]
[[ $(grep -Fxc '  name: bridge' <<<"$full") == 3 && $(grep -Fxc '  namespace: mesh' <<<"$full") == 3 ]]
[[ $(grep -Fxc '  name: node-usage' <<<"$full") == 2 && $(grep -Fxc '  namespace: nodes' <<<"$full") == 2 ]]
[[ $full == *$'    matchLabels:\n      app.kubernetes.io/name: bridge\n      app.kubernetes.io/instance: bridge\n  template:'* ]]
[[ $full == *$'    matchLabels:\n      app.kubernetes.io/name: node-usage\n  template:'* ]]
[[ $full == *$'  selector:\n    app.kubernetes.io/name: bridge\n    app.kubernetes.io/instance: bridge\n  ports:'* ]]
[[ $(grep -Fc "image: \"example.org/adapter@$digest\"" <<<"$full") == 2 ]]
[[ $(grep -Fc 'name: registry-pull' <<<"$full") == 2 ]]
for arg in wake-demand-metric=pool_demand wake-demand-ttl=150s wake-handoff-grace=30s tenant-id=acme \
	cluster-domain=example.internal resume-retry-timeout=60s ate-preview-allowed=true router-mode=path \
	jwt-jwks-url=https://idp.example.org/jwks jwt-allowed-algs=ML-DSA-65,ES256 \
	'zone-map={\"apps\":\"app\",\"dev\":\"coder\"}' \
	'pool-map={\"apps\":{\"namespace\":\"apps-ns\",\"pool\":\"web\"}}' \
	'template-map={\"app\":{\"atespace\":\"apps\",\"name\":\"app-base\"},\"coder\":{\"atespace\":\"dev\",\"name\":\"coder-base\"}}' \
	'egress-policy-map={\"app\":{\"rules\":[{\"http\":{\"effects\":{\"replaceHeaders\":[{\"actorJwt\":{\"audiences\":[\"state\"],\"expirationSeconds\":900},\"header\":\"authorization\",\"prefix\":\"Bearer \"}]},\"hostnames\":[\"state.apps-ns.svc\"],\"ports\":{\"numbers\":[8080]}}}]},\"coder\":{\"rules\":[]}}' \
	'service-callers={\"clients/api\":\"backend\"}' service-token-audience=session-mesh-service \
	kube-tokenreview-url=https://kubernetes.default.svc/apis/authentication.k8s.io/v1/tokenreviews \
	kube-ca=/var/run/secrets/kube-api/ca.crt kube-bearer-file=/var/run/secrets/kube-api/token \
	meter-endpoint=meter.mesh.svc:50052 meter-auth-token-file=/var/run/secrets/meter/token \
	meter-tls-ca=/etc/substrate-adapter/tls/ca.crt compute-ingest-listen=:8443 \
	compute-ingest-tls-cert=/etc/substrate-adapter/tls/tls.crt \
	compute-ingest-tls-key=/etc/substrate-adapter/tls/tls.key collector-callers=nodes/node-usage \
	collector-token-audience=session-mesh-compute-ingest mode=cgroup-collector cgroup-root=/host/cgroup \
	collect-interval=15s ingest-url=https://bridge.mesh.svc:8443/v1/compute-samples \
	ingest-tls-ca=/var/run/secrets/ingest/ca.crt ingest-token-file=/var/run/secrets/ingest/token; do
	if ! grep -Fq -- "- \"--$arg\"" <<<"$full"; then
		echo "Missing --$arg" >&2
		exit 1
	fi
done
[[ $full != *'name: meter-ca'* ]]
check_pod "$full" Deployment '
	([.containers[0].volumeMounts[].name] | join(",")) == ([.volumes[].name] | join(",")) and
	([.containers[0].ports[] | .name + ":" + (.containerPort | tostring)] | join(" ")) ==
		"grpc:50051 metrics:9090 ingest:8443" and
	.nodeSelector.disk == "ssd" and .tolerations[0].key == "adapter" and (.affinity | has("nodeAffinity")) and
	(.volumes[] | select(.name == "tls") | .secret |
		(.secretName == "bridge-tls" and .defaultMode == 0440 and (.items | length) == 3)) and
	(.volumes[] | select(.name == "meter-token") | .projected.sources[0].serviceAccountToken.audience) ==
		"session-mesh-meter" and
	(.volumes[] | select(.name == "kube-api") | .projected.sources |
		((.[0].serviceAccountToken | has("audience") | not) and .[1].configMap.name == "kube-root-ca.crt"))'
check_pod "$full" DaemonSet '
	.serviceAccountName == "node-usage" and .nodeSelector.sandboxes == "true" and
	.tolerations[0].operator == "Exists" and (.containers | length) == 1 and
	.containers[0].env[0].name == "NODE_NAME" and
	.containers[0].env[0].valueFrom.fieldRef.fieldPath == "spec.nodeName" and
	(.containers[0].volumeMounts | all_c(.readOnly == true)) and
	.containers[0].volumeMounts[0].mountPath == "/host/cgroup" and
	.containers[0].resources.limits.memory == "96Mi" and
	.volumes[0].hostPath.path == "/sys/fs/cgroup" and .volumes[0].hostPath.type == "Directory" and
	(.volumes[1].projected.sources | length) == 2 and
	.volumes[1].projected.sources[0].serviceAccountToken.audience == "session-mesh-compute-ingest" and
	.volumes[1].projected.sources[1].clusterTrustBundle.name == "bridge-ca"'
if [[ -n ${YQ_BIN:-} ]]; then
	[[ $("$YQ_BIN" -N 'select(.kind == "Service") | .spec.ports[] | .name + ":" + .port' <<<"$full") == $'grpc:50051\nmetrics:9090\ningest:8443' ]]
	[[ $("$YQ_BIN" -N 'select(.metadata.namespace == "nodes") | .metadata.annotations."example.org/order"' <<<"$full") == $'-1\n2' ]]
	[[ $("$YQ_BIN" -N 'select(.spec.template) | .spec.template.metadata.annotations."example.org/pod"' <<<"$full" | sort) == $'adapter\ncollector' ]]
fi

# The Service can have its own name, which the collector then uses.
renamed=$("$helm" template bridge "$chart" --namespace mesh -f "$tmp/full.yaml" --set service.name=runtime \
	--set computeIngest.port=9443 --set-string cgroupCollector.name= --set-string cgroupCollector.namespace= \
	--set 'computeIngest.callers={mesh/bridge-cgroup-collector}')
[[ $renamed == *$'kind: Service\nmetadata:\n  name: runtime\n'* && $renamed == *$'kind: Deployment\nmetadata:\n  name: bridge\n'* ]]
[[ $renamed == *'--ingest-url=https://runtime.mesh.svc:9443/v1/compute-samples'* ]]
[[ $(grep -Fxc '  name: bridge-cgroup-collector' <<<"$renamed") == 2 && $(grep -Fxc '  namespace: mesh' <<<"$renamed") == 5 ]]
# A label value holds at most 63 characters.
long=$(render "${zones[@]}" --set fullnameOverride="$(printf 'n%.0s' {1..80})" --set cgroupCollector.enabled=true \
	--set cgroupCollector.ingestUrl=https://ingest.example.org)
[[ -z $(sed -n 's/^ *\(app.kubernetes.io\/\)\?name: \([a-z-]*\)$/\2/p' <<<"$long" | awk 'length > 63') ]]
[[ $long == *'n-cgroup-collector'* ]]

# The collector can run alone, for an adapter elsewhere.
alone=(--set adapter.enabled=false --set cgroupCollector.enabled=true)
expect_failure 'cgroupCollector.ingestUrl is required' "${alone[@]}"
alone+=(--set cgroupCollector.ingestUrl=https://ingest.example.org:8443)
collector=$(render "${alone[@]}")
check_manifest "$collector"
check_start "$collector" DaemonSet 'collecting sandbox cgroups'
[[ $(grep '^kind: ' <<<"$collector") == $'kind: ServiceAccount\nkind: DaemonSet' ]]
[[ $collector == *'"--ingest-url=https://ingest.example.org:8443"'* && $collector != *'--ingest-tls-ca'* ]]
[[ $collector == *'name: test-ate-mesh-substrate-adapter-cgroup-collector'* && $collector != *clusterTrustBundle* ]]
secret_ca=$(render "${alone[@]}" --set cgroupCollector.ingestCaSecretName=ingest-ca)
check_flags "$secret_ca"
[[ $secret_ca == *'--ingest-tls-ca=/var/run/secrets/ingest/ca.crt'* && $secret_ca != *clusterTrustBundle* ]]
check_pod "$secret_ca" DaemonSet '.volumes[1].projected.sources[1].secret |
	(.name == "ingest-ca" and .items[0].path == "ca.crt" and .items[0].mode == 0444)'
expect_failure 'not both' "${alone[@]}" --set cgroupCollector.ingestCaSecretName=ingest-ca \
	--set cgroupCollector.ingestTrustBundleName=ingest-ca
expect_failure 'cgroupCollector.ingestTokenAudience is required' "${alone[@]}" \
	--set-string cgroupCollector.ingestTokenAudience=
expect_failure 'cgroupCollector.ingestUrl must use https://' --set adapter.enabled=false \
	--set cgroupCollector.enabled=true --set cgroupCollector.ingestUrl=http://ingest.example.org:8443
expect_failure 'cgroupCollector.ingestUrl is required' "${zones[@]}" --set cgroupCollector.enabled=true
expect_failure 'cgroupCollector.name must differ' "${zones[@]}" --set nameOverride=same \
	--set cgroupCollector.enabled=true --set cgroupCollector.name=same \
	--set cgroupCollector.ingestUrl=https://ingest.example.org
expect_failure 'cgroupCollector.name must differ' "${zones[@]}" --set fullnameOverride=shared \
	--set cgroupCollector.enabled=true --set cgroupCollector.name=shared \
	--set cgroupCollector.ingestUrl=https://ingest.example.org
expect_failure 'computeIngest.callers must include' "${zones[@]}" --set meter.enabled=true \
	--set meter.endpoint=meter:50052 --set computeIngest.enabled=true \
	--set 'computeIngest.callers={other/sa}' --set cgroupCollector.enabled=true
expect_failure 'cgroupCollector.ingestTokenAudience must match' "${zones[@]}" --set meter.enabled=true \
	--set meter.endpoint=meter:50052 --set computeIngest.enabled=true \
	--set 'computeIngest.callers={mesh/test-ate-mesh-substrate-adapter-cgroup-collector}' \
	--set cgroupCollector.enabled=true --set cgroupCollector.ingestTokenAudience=other-aud
expect_failure 'ate.jwtIssuer is required' "${zones[@]}" --set-string ate.jwtIssuer=
expect_failure 'zoneMap keys and values must be non-empty' --set-string zoneMap.dev=
expect_failure 'enable adapter.enabled, cgroupCollector.enabled or both' "${zones[@]}" --set adapter.enabled=false

v1=$(render "${zones[@]}" --set ate.preconditions=false)
check_start "$v1" Deployment 'READY '
[[ $v1 == *'"--ate-preconditions=false"'* && $defaults != *'--ate-preconditions'* ]]
no_metrics=$(render "${zones[@]}" --set metrics.enabled=false --set metrics.wakeDemandMetric=pool_demand)
check_manifest "$no_metrics"
refute 'metrics|wake-demand|9090' "$no_metrics"

# Without client certificates, the callers need a bearer token.
expect_failure 'tls.clientCaEnabled=false requires authSecretName' "${zones[@]}" --set tls.clientCaEnabled=false
bearer=$(render "${zones[@]}" --set tls.clientCaEnabled=false --set authSecretName=callers)
check_flags "$bearer"
[[ $bearer != *'--tls-ca='* && $bearer != *'{ key: ca.crt, path: ca.crt }'* ]]
check_pod "$bearer" Deployment '.containers[0].env[0] | (.name == "MESH_ADAPTER_AUTH_TOKEN" and
	.valueFrom.secretKeyRef.name == "callers" and .valueFrom.secretKeyRef.key == "token")'
expect_failure 'tls.serverSecretName is required' "${zones[@]}" --set-string tls.serverSecretName=
expect_failure 'tenantId is required' "${zones[@]}" --set-string tenantId=

# The CA of ATE: one named bundle or a Secret replaces the signer.
named=$(render "${zones[@]}" --set ate.caTrustBundle.name=ate-ca)
check_pod "$named" Deployment '.volumes[] | select(.name == "ate-ca") | .projected.sources[0].clusterTrustBundle |
	(.name == "ate-ca" and (has("signerName") | not) and (has("labelSelector") | not))'
from_secret=$(render "${zones[@]}" --set ate.caSecretName=ate-ca)
[[ $from_secret != *clusterTrustBundle* && $from_secret == *'secretName: "ate-ca"'* ]]
any_label=$(render "${zones[@]}" --set ate.caTrustBundle.labelSelector=null)
check_pod "$any_label" Deployment '.volumes[] | select(.name == "ate-ca") |
	.projected.sources[0].clusterTrustBundle.labelSelector | (tag == "!!map" and length == 0)'
expect_failure 'not both' "${zones[@]}" --set ate.caTrustBundle.name=a --set ate.caSecretName=b
expect_failure 'ate needs caTrustBundle.name' "${zones[@]}" --set-string ate.caTrustBundle.signerName=

# The meter, its CA and the ingest.
meter=("${zones[@]}" --set meter.enabled=true --set meter.endpoint=meter:50052)
metered=$(render "${meter[@]}")
check_manifest "$metered"
[[ $metered != *kube-api* && $metered != *ingest* && $metered == *'--meter-tls-ca=/etc/substrate-adapter/tls/ca.crt'* ]]
for source in caTrustBundleName caSecretName; do
	other_ca=$(render "${meter[@]}" --set "meter.$source=meter-ca")
	check_manifest "$other_ca"
	check_start "$other_ca" Deployment 'READY '
	[[ $other_ca == *'--meter-tls-ca=/etc/substrate-adapter/meter-ca/ca.crt'* ]]
	[[ $other_ca == *'name: meter-ca, mountPath: /etc/substrate-adapter/meter-ca, readOnly: true'* ]]
done
system_roots=$(render "${meter[@]}" --set-string meter.caPath=)
[[ $system_roots == *'--meter-endpoint='* && $system_roots != *'--meter-tls-ca'* ]]
expect_failure 'meter.enabled requires' "${zones[@]}" --set meter.enabled=true
expect_failure 'meter.enabled requires' "${meter[@]}" --set-string meter.tokenAudience=
expect_failure 'not both' "${meter[@]}" --set meter.caTrustBundleName=a --set meter.caSecretName=b
expect_failure 'mounts no ca.crt' "${meter[@]}" --set tls.clientCaEnabled=false --set authSecretName=callers
expect_failure 'computeIngest.enabled requires meter.enabled' "${zones[@]}" --set computeIngest.enabled=true \
	--set 'computeIngest.callers={ns/sa}'
expect_failure 'computeIngest.enabled requires computeIngest.callers' "${meter[@]}" --set computeIngest.enabled=true
ingest=("${meter[@]}" --set computeIngest.enabled=true --set 'computeIngest.callers={ns/a,ns/b}')
expect_failure 'computeIngest.enabled requires computeIngest.callers' "${ingest[@]}" \
	--set-string computeIngest.tokenAudience=
expect_failure 'serviceCallers.kubeTokenReviewUrl is required' "${ingest[@]}" \
	--set-string serviceCallers.kubeTokenReviewUrl=

# Only a listener that checks ServiceAccount tokens gets a token for the Kubernetes API.
ingested=$(render "${ingest[@]}")
callers=(--set serviceCallers.enabled=true --set 'serviceCallers.callers.ns/api=backend')
called=$(render "${zones[@]}" "${callers[@]}")
for manifest in "$ingested" "$called"; do
	check_manifest "$manifest"
	check_start "$manifest" Deployment 'READY '
	[[ $(grep -Ec -- '--kube-(tokenreview-url|ca|bearer-file)=|name: kube-api' <<<"$manifest") == 5 ]]
done
[[ $ingested == *'--collector-callers=ns/a,ns/b'* && $ingested != *'--service-'* && $called != *'--collector-'* ]]
expect_failure 'requires serviceCallers.tokenAudience' "${zones[@]}" "${callers[@]}" \
	--set-string serviceCallers.tokenAudience=

# The release workflow pins the image of both workloads.
if [[ -n ${YQ_BIN:-} ]]; then
	stamp="$repo/scripts/stamp-substrate-chart.sh"
	cp -r "$chart" "$tmp/chart"
	HELM_BIN=$helm "$stamp" "$tmp/chart" example.org/stamped "$digest"
	stamped=$("$helm" template test "$tmp/chart" "${zones[@]}")
	[[ $stamped == *"image: \"example.org/stamped@$digest\""* ]]
	if HELM_BIN=$helm "$stamp" "$tmp/chart" example.org/stamped sha256:short 2>/dev/null; then
		echo 'The stamping must refuse an invalid digest' >&2
		exit 1
	fi
	# An image outside the shared settings must fail the check.
	sed -i 's/{{ include "substrate-adapter.image" . | quote }}/other:latest/' "$tmp/chart/templates/cgroup-collector.yaml"
	if HELM_BIN=$helm "$stamp" "$tmp/chart" example.org/stamped "$digest" 2>/dev/null; then
		echo 'The stamping must refuse an image without the digest' >&2
		exit 1
	fi
fi
echo 'All chart checks passed.'
