{{- define "penthound-hub.secretName" -}}
{{- if .Values.existingSecret }}{{ .Values.existingSecret }}{{ else }}penthound-hub{{ end -}}
{{- end -}}

{{- define "penthound-hub.labels" -}}
app.kubernetes.io/name: penthound-hub
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
squadName: {{ .Values.labels.squadName }}
applicationType: {{ .Values.labels.applicationType }}
serviceType: {{ .Values.labels.serviceType }}
{{- end -}}

{{- define "penthound-hub.selectorLabels" -}}
app.kubernetes.io/name: penthound-hub
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
