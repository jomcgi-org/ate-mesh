#!/usr/bin/env bash
# Pin the image of a copy of the substrate adapter chart by digest, then check the render.
# Usage: scripts/stamp-substrate-chart.sh CHART_DIR IMAGE_REPO IMAGE_DIGEST
# Needs helm and mikefarah/yq, or HELM_BIN and YQ_BIN. The release workflow runs it on a
# temporary copy.
set -euo pipefail

helm=${HELM_BIN:-helm}
yq=${YQ_BIN:-yq}
chart=$1
export IMAGE_REPO=$2 IMAGE_DIGEST=$3
if [[ ! $IMAGE_DIGEST =~ ^sha256:[0-9a-f]{64}$ ]]; then
	echo "Invalid digest: $IMAGE_DIGEST" >&2
	exit 1
fi

"$yq" -i '
	.image.repository = strenv(IMAGE_REPO) |
	.image.digest = strenv(IMAGE_DIGEST)
' "$chart/values.yaml"

# The adapter and the cgroup collector use the same image.
images=$("$helm" template stamp "$chart" --set adapter.enabled=true --set cgroupCollector.enabled=true \
	--set zoneMap.example=example --set meter.enabled=true --set meter.endpoint=meter:50052 \
	--set computeIngest.enabled=true \
	--set 'computeIngest.callers={default/stamp-ate-mesh-substrate-adapter-cgroup-collector}' |
	"$yq" -N 'select(.kind == "Deployment" or .kind == "DaemonSet" or .kind == "StatefulSet" or .kind == "Pod" or .kind == "Job") | (.spec.template.spec.initContainers // []) + (.spec.template.spec.containers // []) + (.spec.initContainers // []) + (.spec.containers // []) | .[].image' |
	sort | uniq -c | awk '{print $1, $2}')
if [[ $images != "2 $IMAGE_REPO@$IMAGE_DIGEST" ]]; then
	printf 'Unexpected images in the stamped chart:\n%s\n' "$images" >&2
	exit 1
fi
