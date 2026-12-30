#!/usr/bin/env bash
# Pin both images of a copy of the chart by digest, then check the render.
# Usage: scripts/stamp-chart.sh CHART_DIR IMAGE_REPO IMAGE_DIGEST ENVOY_REPO ENVOY_DIGEST
# Needs helm and mikefarah/yq. The release workflow runs it on a temporary copy.
set -euo pipefail

chart=$1
export IMAGE_REPO=$2 IMAGE_DIGEST=$3 ENVOY_REPO=$4 ENVOY_DIGEST=$5
for digest in "$IMAGE_DIGEST" "$ENVOY_DIGEST"; do
	if [[ ! $digest =~ ^sha256:[0-9a-f]{64}$ ]]; then
		echo "Invalid digest: $digest" >&2
		exit 1
	fi
done

yq -i '
	.image.repository = strenv(IMAGE_REPO) |
	.image.digest = strenv(IMAGE_DIGEST) |
	.wedges.ingress.envoySidecar.dynamicModule.image.repository = strenv(ENVOY_REPO) |
	.wedges.ingress.envoySidecar.dynamicModule.image.digest = strenv(ENVOY_DIGEST)
' "$chart/values.yaml"

# The init containers and the broker use the first image, and Envoy the second.
images=$(helm template stamp "$chart" --set wedges.ingress.enabled=true \
	--set wedges.ingress.envoySidecar.enabled=true \
	--set wedges.ingress.envoySidecar.dynamicModule.enabled=true |
	sed -n 's/^ *image: "\(.*\)"$/\1/p' | sort | uniq -c | awk '{print $1, $2}')
expected=$(printf '%s\n' "3 $IMAGE_REPO@$IMAGE_DIGEST" "1 $ENVOY_REPO@$ENVOY_DIGEST")
if [[ $(sort <<<"$images") != "$(sort <<<"$expected")" ]]; then
	printf 'Unexpected images in the stamped chart:\n%s\n' "$images" >&2
	exit 1
fi
