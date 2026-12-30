{{- define "penthound-connector.fullname" -}}
{{- printf "penthound-connector-%s" (required "connector.name is required" .Values.connector.name) -}}
{{- end -}}

{{- define "penthound-connector.secretName" -}}
{{- if .Values.existingSecret }}{{ .Values.existingSecret }}{{ else }}{{ include "penthound-connector.fullname" . }}{{ end -}}
{{- end -}}

{{- define "penthound-connector.labels" -}}
app.kubernetes.io/name: penthound-connector
app.kubernetes.io/instance: {{ .Values.connector.name }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
squadName: {{ .Values.labels.squadName }}
applicationType: {{ .Values.labels.applicationType }}
serviceType: {{ .Values.labels.serviceType }}
{{- end -}}

{{- define "penthound-connector.selectorLabels" -}}
app.kubernetes.io/name: penthound-connector
app.kubernetes.io/instance: {{ .Values.connector.name }}
{{- end -}}
