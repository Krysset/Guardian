{{/* Names and labels. */}}
{{- define "guardian.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "guardian.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{- .Release.Name | trunc 63 | trimSuffix "-" -}}
{{- else -}}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}
{{- end -}}

{{- define "guardian.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
app.kubernetes.io/name: {{ include "guardian.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end -}}

{{- define "guardian.backendSelector" -}}
app.kubernetes.io/name: {{ include "guardian.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: backend
{{- end -}}

{{- define "guardian.postgresSelector" -}}
app.kubernetes.io/name: {{ include "guardian.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: postgres
{{- end -}}

{{- define "guardian.postgresName" -}}
{{- printf "%s-postgres" (include "guardian.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/* The host of issuerURL, for routing. */}}
{{- define "guardian.host" -}}
{{- (urlParse (required "issuerURL is required" .Values.issuerURL)).hostname -}}
{{- end -}}

{{/* The Secret holding the database password. */}}
{{- define "guardian.dbPasswordSecret" -}}
{{- default .Values.secrets.existingSecret .Values.database.passwordSecret -}}
{{- end -}}

{{- define "guardian.image" -}}
{{- printf "%s:%s" (required "backend.image.repository is required" .Values.backend.image.repository) (default .Chart.AppVersion .Values.backend.image.tag) -}}
{{- end -}}

{{- define "guardian.frontendName" -}}
{{- printf "%s-frontend" (include "guardian.fullname" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "guardian.frontendSelector" -}}
app.kubernetes.io/name: {{ include "guardian.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: frontend
{{- end -}}

{{- define "guardian.frontendImage" -}}
{{- printf "%s:%s" (required "frontend.image.repository is required when frontend.enabled is true" .Values.frontend.image.repository) (default .Chart.AppVersion .Values.frontend.image.tag) -}}
{{- end -}}

{{/* Pods of this release that run the guardian binary and so may reach the database: the backend (and its
     migration init container) and the backup CronJob. */}}
{{- define "guardian.databaseClient" -}}
guardian.dev/database-client: "true"
{{- end -}}

{{/* The role that runs migrations, and Guardian's own: with an external database they may be one role, and
     then nothing is granted. */}}
{{- define "guardian.migrationUser" -}}
{{- default .Values.database.user .Values.database.migrationUser -}}
{{- end -}}
{{- define "guardian.dbUser" -}}
{{- .Values.database.user -}}
{{- end -}}

{{/* The environment of `guardian migrate` in the backend's init container: the database as the migration
     role, the role to grant to, the issuer, the keyring file, the TLS policy and config.extraEnv, which the
     command checks the same way the server does. Not the ConfigMap: migrating needs none of the rest. */}}
{{/* Where the database is, as environment variables (name: value), the same for the backend, its migrations
     and backups. The role (DB_USER) differs, so it is not here. */}}
{{- define "guardian.dbConnection" -}}
{{- if eq .Values.database.mode "bundled" }}
DB_HOST: {{ include "guardian.postgresName" . | quote }}
DB_PORT: "5432"
DB_SSLMODE: {{ include "guardian.pgSSLMode" . | quote }}
{{- else }}
DB_HOST: {{ required "database.external.host is required when database.mode is external" .Values.database.external.host | quote }}
DB_PORT: {{ .Values.database.external.port | quote }}
DB_SSLMODE: {{ .Values.database.external.sslMode | quote }}
{{- end }}
DB_NAME: {{ .Values.database.name | quote }}
{{- if include "guardian.dbCA" . }}
DB_SSLROOTCERT: {{ include "guardian.dbCAPath" . | quote }}
{{- end }}
{{- end -}}

{{- define "guardian.migrateEnv" -}}
- name: ISSUER_URL
  value: {{ trimSuffix "/" .Values.issuerURL | quote }}
- name: TLS_POST_QUANTUM
  value: {{ .Values.config.postQuantumTLS | quote }}
{{- range $name, $value := .Values.config.extraEnv }}
- name: {{ $name }}
  value: {{ $value | quote }}
{{- end }}
- name: LOG_FORMAT
  value: {{ .Values.config.log.format | quote }}
- name: KEY_ENCRYPTION_KEYS_FILE
  value: /etc/guardian/keyring/keys
{{- range $name, $value := include "guardian.dbConnection" . | fromYaml }}
- name: {{ $name }}
  value: {{ $value | quote }}
{{- end }}
- name: DB_USER
  value: {{ include "guardian.migrationUser" . | quote }}
- name: DB_MAX_CONNS
  value: "2"
{{- if eq (include "guardian.migrationUser" .) (include "guardian.dbUser" .) }}
- name: DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "guardian.dbPasswordSecret" . }}
      key: {{ .Values.database.passwordKey }}
{{- else }}
- name: DB_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "guardian.dbPasswordSecret" . }}
      key: {{ .Values.database.migrationPasswordKey }}
- name: DB_MIGRATE_GRANT_TO
  value: {{ include "guardian.dbUser" . | quote }}
{{- end }}
{{- end -}}

{{/* The database's certificate authority: an external database's database.external.caSecret, or the
     bundled Postgres' own (tls.mode generate or secret). */}}
{{- define "guardian.dbCA" -}}
{{- if and (eq .Values.database.mode "external") .Values.database.external.caSecret -}}true{{- end -}}
{{- if has (include "guardian.pgTLSMode" .) (list "generate" "secret") -}}true{{- end -}}
{{- end -}}

{{- define "guardian.dbCAKey" -}}
{{- if eq .Values.database.mode "external" -}}{{ .Values.database.external.caKey }}{{- else -}}ca.crt{{- end -}}
{{- end -}}

{{- define "guardian.dbCAPath" -}}/etc/guardian/db-ca/{{ include "guardian.dbCAKey" . }}{{- end -}}

{{- define "guardian.dbCAMount" -}}
{{- if include "guardian.dbCA" . }}
- name: db-ca
  mountPath: /etc/guardian/db-ca
  readOnly: true
{{- end }}
{{- end -}}

{{- define "guardian.dbCAVolume" -}}
{{- if include "guardian.dbCA" . }}
- name: db-ca
  secret:
    secretName: {{ ternary .Values.database.external.caSecret (include "guardian.pgTLSSecret" .) (eq .Values.database.mode "external") }}
    defaultMode: 0440
    items:
      - key: {{ include "guardian.dbCAKey" . }}
        path: {{ include "guardian.dbCAKey" . }}
{{- end }}
{{- end -}}

{{/* The bundled Postgres' TLS mode: generate, secret or disabled; "" for an external database. */}}
{{- define "guardian.pgTLSMode" -}}
{{- if eq .Values.database.mode "bundled" -}}{{ (.Values.database.bundled.tls | default dict).mode | default "generate" }}{{- end -}}
{{- end -}}

{{/* The DB_SSLMODE of the bundled Postgres. */}}
{{- define "guardian.pgSSLMode" -}}
{{- if eq (include "guardian.pgTLSMode" .) "disabled" -}}disable{{- else -}}verify-full{{- end -}}
{{- end -}}

{{- define "guardian.pgTLSSecret" -}}
{{- if eq (include "guardian.pgTLSMode" .) "secret" -}}{{ .Values.database.bundled.tls.secretName }}{{- else -}}{{ include "guardian.postgresName" . }}-tls{{- end -}}
{{- end -}}

{{/* guardian.pgTLSGenerated makes, once per render, the certificate authority and server certificate of
     tls.mode generate, or reuses those in the cluster while they have more than a year left, and keeps them
     in .Values.__guardianPgTLS (ca, crt, key: base64; notAfter: Unix time), so every template sees the same.
     Renewing replaces both: a new authority, which Guardian's pods load when they restart with it. */}}
{{- define "guardian.pgTLSGenerated" -}}
{{- if not (hasKey .Values "__guardianPgTLS") -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace (include "guardian.pgTLSSecret" .) | default dict -}}
{{- $have := $existing.data | default dict -}}
{{- $annotations := ($existing.metadata | default dict).annotations | default dict -}}
{{- $notAfter := get $annotations "guardian.dev/not-after" | default "0" | int64 -}}
{{- $now := now | unixEpoch | int64 -}}
{{- if and (index $have "tls.crt") (index $have "tls.key") (index $have "ca.crt") (gt $notAfter (add $now 31536000)) -}}
{{- $_ := set .Values "__guardianPgTLS" (dict "ca" (index $have "ca.crt") "crt" (index $have "tls.crt") "key" (index $have "tls.key") "notAfter" $notAfter) -}}
{{- else -}}
{{- $pg := include "guardian.postgresName" . -}}
{{- $ns := .Release.Namespace -}}
{{- $ca := genCAWithKey (printf "%s certificate authority" $pg) 3650 (genPrivateKey "rsa") -}}
{{- $hosts := list $pg (printf "%s.%s" $pg $ns) (printf "%s.%s.svc" $pg $ns) (printf "%s.%s.svc.cluster.local" $pg $ns) -}}
{{- $cert := genSignedCertWithKey $pg nil $hosts 3650 $ca (genPrivateKey "rsa") -}}
{{- $_ := set .Values "__guardianPgTLS" (dict "ca" ($ca.Cert | b64enc) "crt" ($cert.Cert | b64enc) "key" ($cert.Key | b64enc) "notAfter" (add $now 315360000)) -}}
{{- end -}}
{{- end -}}
{{- end -}}

{{/* A pod annotation that changes when the generated certificates do, so the pods load the new ones. */}}
{{- define "guardian.pgTLSChecksum" -}}
{{- if eq (include "guardian.pgTLSMode" .) "generate" -}}
{{- include "guardian.pgTLSGenerated" . -}}
checksum/postgres-tls: {{ .Values.__guardianPgTLS.crt | sha256sum | quote }}
{{- end -}}
{{- end -}}

{{/* The keyring volume, shared by every pod that runs the guardian binary. */}}
{{- define "guardian.keyringVolume" -}}
- name: keyring
  secret:
    secretName: {{ .Values.secrets.existingSecret }}
    defaultMode: 0440   # readable by the pod's fsGroup (podSecurityContext)
    items:
      - key: {{ .Values.secrets.keys.keyEncryptionKeys }}
        path: keys
{{- end -}}

{{/* topologySpreadConstraints for a Deployment's pods: the values' own, or one spreading them over nodes.
     Call with (dict "pod" <the pod's values> "selector" <its selector labels>). */}}
{{- define "guardian.spread" -}}
{{- if .pod.topologySpreadConstraints }}
topologySpreadConstraints:
  {{- toYaml .pod.topologySpreadConstraints | nindent 2 }}
{{- else if .pod.spreadAcrossNodes }}
topologySpreadConstraints:
  - maxSkew: 1
    topologyKey: kubernetes.io/hostname
    whenUnsatisfiable: {{ .pod.spreadAcrossNodes }}
    labelSelector:
      matchLabels:
        {{- .selector | nindent 8 }}
{{- end }}
{{- end -}}
