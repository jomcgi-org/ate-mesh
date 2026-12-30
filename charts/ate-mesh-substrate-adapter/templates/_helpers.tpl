{{- define "substrate-adapter.name" -}}
{{- .Values.nameOverride | default .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end }}

{{- define "substrate-adapter.fullname" -}}
{{- if .Values.fullnameOverride -}}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name (include "substrate-adapter.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end }}

{{- define "substrate-adapter.serviceName" -}}
{{- .Values.service.name | default (include "substrate-adapter.fullname" .) -}}
{{- end }}

{{- define "substrate-adapter.selector" -}}
app.kubernetes.io/name: {{ include "substrate-adapter.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "substrate-adapter.labels" -}}
{{ include "substrate-adapter.selector" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}

{{- define "substrate-adapter.image" -}}
{{- if .Values.image.digest -}}
{{- printf "%s@%s" .Values.image.repository .Values.image.digest -}}
{{- else if .Values.image.tag -}}
{{- printf "%s:%s" .Values.image.repository .Values.image.tag -}}
{{- else -}}
{{- fail "image.digest or image.tag is required" -}}
{{- end -}}
{{- end }}

{{/* Return a non-empty string when a listener checks ServiceAccount tokens. */}}
{{- define "substrate-adapter.tokenReview" -}}
{{- if or (and .Values.serviceCallers.enabled .Values.serviceCallers.callers) .Values.computeIngest.enabled -}}
true
{{- end -}}
{{- end }}

{{/* The directory of the server certificate, and the mounted CA of the meter. */}}
{{- define "substrate-adapter.tlsDir" -}}/etc/substrate-adapter/tls{{- end }}
{{- define "substrate-adapter.meterCaDir" -}}/etc/substrate-adapter/meter-ca{{- end }}

{{/* The CA file of the meter, or an empty string for the system roots. */}}
{{- define "substrate-adapter.meterCaFile" -}}
{{- if or .Values.meter.caTrustBundleName .Values.meter.caSecretName -}}
{{ include "substrate-adapter.meterCaDir" . }}/ca.crt
{{- else -}}
{{ .Values.meter.caPath }}
{{- end -}}
{{- end }}

{{- define "substrate-adapter.collectorName" -}}
{{- if .Values.cgroupCollector.name -}}
{{- .Values.cgroupCollector.name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- /* The name is also a label value, which holds at most 63 characters. */ -}}
{{- printf "%s-cgroup-collector" (include "substrate-adapter.fullname" . | trunc 46 | trimSuffix "-") -}}
{{- end -}}
{{- end }}

{{- define "substrate-adapter.collectorNamespace" -}}
{{- .Values.cgroupCollector.namespace | default .Release.Namespace -}}
{{- end }}

{{/* The name alone selects the pods, so a DaemonSet from plain manifests can move into
a release with its selector unchanged. */}}
{{- define "substrate-adapter.collectorSelector" -}}
app.kubernetes.io/name: {{ include "substrate-adapter.collectorName" . }}
{{- end }}

{{- define "substrate-adapter.collectorLabels" -}}
{{ include "substrate-adapter.collectorSelector" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}

{{- define "substrate-adapter.ingestUrl" -}}
{{- .Values.cgroupCollector.ingestUrl | default (printf "https://%s.%s.svc:%d/v1/compute-samples" (include "substrate-adapter.serviceName" .) .Release.Namespace (int .Values.computeIngest.port)) -}}
{{- end }}
