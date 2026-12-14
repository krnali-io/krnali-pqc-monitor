{{- define "pqc.name" -}}
{{- if gt (len .Release.Name) 52 }}{{ fail "Use a release name of at most 52 characters for a CronJob" }}{{ end -}}
{{- .Release.Name -}}
{{- end -}}
{{- define "pqc.labels" -}}
app.kubernetes.io/name: krnali-pqc-monitor
app.kubernetes.io/instance: {{ .Release.Name | quote }}
{{- end -}}
