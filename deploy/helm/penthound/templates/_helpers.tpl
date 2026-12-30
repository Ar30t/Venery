{{/*
Stable selector labels for the WEB workload. These MUST exactly match the labels
kustomize's legacy commonLabels stamped on the live objects, because a Deployment's
spec.selector is immutable — a mismatch makes `helm upgrade` fail to adopt it.
Live set (verified): name=penthound, part-of=penthound, component=penthound-web.
*/}}
{{- define "penthound.web.selectorLabels" -}}
app.kubernetes.io/name: penthound
app.kubernetes.io/part-of: penthound
app.kubernetes.io/component: penthound-web
{{- end -}}

{{- define "penthound.sandbox.selectorLabels" -}}
app.kubernetes.io/name: penthound
app.kubernetes.io/part-of: penthound
app.kubernetes.io/component: penthound-sandbox
{{- end -}}

{{/*
Common metadata labels (superset of the selector; goes on metadata.labels only, never
in a selector — safe to change without triggering immutable-field errors or rollouts).
Includes the Kyverno require-labels set.
*/}}
{{- define "penthound.commonLabels" -}}
app.kubernetes.io/name: penthound
app.kubernetes.io/part-of: penthound
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
squadName: {{ .Values.labels.squadName }}
applicationType: {{ .Values.labels.applicationType }}
serviceType: {{ .Values.labels.serviceType }}
{{- end -}}
