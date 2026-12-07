{{- define "sq.name" -}}{{ .Release.Name }}-api{{- end -}}
{{- define "sq.labels" -}}
app.kubernetes.io/name: secure-quote
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end -}}
{{- define "sq.selector" -}}
app.kubernetes.io/name: secure-quote
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}
