{{- define "kooper8-agent.name" -}}kooper8-agent{{- end -}}

{{- define "kooper8-agent.labels" -}}
app.kubernetes.io/name: kooper8-agent
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version }}
{{- end -}}

{{- define "kooper8-agent.selector" -}}
app.kubernetes.io/name: kooper8-agent
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end -}}

{{- define "kooper8-agent.credSecret" -}}{{ .Release.Name }}-credentials{{- end -}}
{{- define "kooper8-agent.lease" -}}{{ .Release.Name }}-leader{{- end -}}
{{- define "kooper8-agent.journal" -}}{{ .Release.Name }}-commands{{- end -}}
{{- define "kooper8-agent.trustSecret" -}}{{ .Release.Name }}-trust{{- end -}}
{{- define "kooper8-agent.joinSecret" -}}
{{- default (printf "%s-join-token" .Release.Name) .Values.existingJoinTokenSecret -}}
{{- end -}}

{{- define "kooper8-agent.image" -}}
{{- if .Values.image.digest -}}
{{ .Values.image.repository }}@{{ .Values.image.digest }}
{{- else -}}
{{ .Values.image.repository }}:{{ default .Chart.AppVersion .Values.image.tag }}
{{- end -}}
{{- end -}}

{{/* Fail early on unsafe or incomplete configuration. */}}
{{- define "kooper8-agent.validate" -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" .Values.clusterId) -}}
{{- fail "clusterId is required and must be a DNS-1123 label" -}}
{{- end -}}
{{- if not (hasPrefix "wss://" .Values.backend.url) -}}{{- fail "backend.url must start with wss://" -}}{{- end -}}
{{- if not (hasPrefix "https://" .Values.backend.enrollUrl) -}}{{- fail "backend.enrollUrl must start with https://" -}}{{- end -}}
{{- if not (contains "BEGIN CERTIFICATE" .Values.backend.caBundle) -}}{{- fail "backend.caBundle must be a PEM certificate bundle" -}}{{- end -}}
{{- if not (contains "BEGIN PUBLIC KEY" .Values.commandSigning.publicKeys) -}}{{- fail "commandSigning.publicKeys must contain a PEM public key" -}}{{- end -}}
{{- if not (has .Values.write.mode (list "none" "direct" "impersonate")) -}}
{{- fail "write.mode must be one of: none, direct, impersonate" -}}
{{- end -}}
{{- if eq .Values.write.mode "impersonate" -}}
{{- if and (empty .Values.write.impersonate.users) (empty .Values.write.impersonate.groups) -}}
{{- fail "write.mode=impersonate requires write.impersonate.users and/or groups (unrestricted impersonation is cluster-admin)" -}}
{{- end -}}
{{- range concat .Values.write.impersonate.users .Values.write.impersonate.groups -}}
{{- if hasPrefix "system:" . -}}{{- fail (printf "refusing to allow impersonation of %q" .) -}}{{- end -}}
{{- end -}}
{{- end -}}
{{- range concat .Values.logs.namespaces .Values.write.namespaces -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" .) -}}{{- fail (printf "namespace %q is not a DNS-1123 label" .) -}}{{- end -}}
{{- end -}}
{{- if .Values.ha.enabled -}}
{{- if lt (int .Values.ha.replicas) 2 -}}{{- fail "ha.enabled needs ha.replicas >= 2" -}}{{- end -}}
{{- if not (has .Values.ha.antiAffinity (list "soft" "hard")) -}}{{- fail "ha.antiAffinity must be soft or hard" -}}{{- end -}}
{{- end -}}
{{- if gt (len .Values.logs.redactPatterns) 64 -}}{{- fail "logs.redactPatterns: at most 64" -}}{{- end -}}
{{- if gt (len .Values.collect.extraResources) 32 -}}{{- fail "collect.extraResources: at most 32" -}}{{- end -}}
{{- range .Values.collect.extraResources -}}
{{- if not (regexMatch "^[a-z0-9]([-a-z0-9.]{0,251}[a-z0-9])?/[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$" .) -}}
{{- fail (printf "collect.extraResources: %q is not group/resource, e.g. argoproj.io/applications" .) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* The built-in collection profiles: kind -> (API group, resource). Keep in
step with builtinProfiles in agent/internal/collector/profiles.go. */}}
{{- define "kooper8-agent.builtinKinds" -}}
Namespace: ["", namespaces]
Node: ["", nodes]
StorageClass: [storage.k8s.io, storageclasses]
PersistentVolume: ["", persistentvolumes]
Deployment: [apps, deployments]
StatefulSet: [apps, statefulsets]
DaemonSet: [apps, daemonsets]
ReplicaSet: [apps, replicasets]
CronJob: [batch, cronjobs]
Job: [batch, jobs]
Service: ["", services]
Ingress: [networking.k8s.io, ingresses]
NetworkPolicy: [networking.k8s.io, networkpolicies]
HorizontalPodAutoscaler: [autoscaling, horizontalpodautoscalers]
PodDisruptionBudget: [policy, poddisruptionbudgets]
PersistentVolumeClaim: ["", persistentvolumeclaims]
Pod: ["", pods]
{{- end -}}
