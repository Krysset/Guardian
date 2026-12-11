{{/* One backup CronJob (templates/jobs/backup.yaml). dict: root, name (backup or backup-<store>),
     destination, schedule, args (where it goes), claim (local) or s3 (a backup.s3 entry), suspend. */}}
{{- define "guardian.backupCronJob" -}}
{{- $ := .root }}
{{- $b := $.Values.backup }}
apiVersion: batch/v1
kind: CronJob
metadata:
  name: {{ include "guardian.fullname" $ }}-{{ .name }}
  labels:
    {{- include "guardian.labels" $ | nindent 4 }}
    app.kubernetes.io/component: backup
    guardian.dev/backup-destination: {{ .destination | replace ":" "-" | quote }}
spec:
  schedule: {{ .schedule | quote }}
  suspend: {{ .suspend | default false }}
  concurrencyPolicy: Forbid
  successfulJobsHistoryLimit: 3
  failedJobsHistoryLimit: 3
  jobTemplate:
    spec:
      backoffLimit: 2
      activeDeadlineSeconds: 3600
      template:
        metadata:
          labels:
            {{- include "guardian.labels" $ | nindent 12 }}
            app.kubernetes.io/component: backup
            {{- include "guardian.databaseClient" $ | nindent 12 }}
        spec:
          restartPolicy: Never
          {{- with $.Values.imagePullSecrets }}
          imagePullSecrets:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          automountServiceAccountToken: false
          securityContext:
            {{- toYaml $.Values.backend.podSecurityContext | nindent 12 }}
          containers:
            - name: backup
              image: {{ include "guardian.image" $ | quote }}
              imagePullPolicy: {{ $.Values.backend.image.pullPolicy }}
              # A container that exits with an error shows its last log lines in `kubectl describe pod`: for
              # Guardian, every configuration problem it found at startup.
              terminationMessagePolicy: FallbackToLogsOnError
              args:
                - backup
                - --execute
                - --reason
                - scheduled backup ({{ .destination }})
                {{- range $b.recipients }}
                - --recipient
                - {{ . | quote }}
                {{- end }}
                {{- range .args }}
                - {{ . | quote }}
                {{- end }}
                {{- if not $b.includeAudit }}
                - --without-audit
                {{- end }}
              envFrom:
                - configMapRef:
                    name: {{ include "guardian.fullname" $ }}
              env:
                - name: KEY_ENCRYPTION_KEYS_FILE
                  value: /etc/guardian/keyring/keys
                - name: DB_MAX_CONNS
                  value: "2"
                - name: DB_PASSWORD
                  valueFrom:
                    secretKeyRef:
                      name: {{ include "guardian.dbPasswordSecret" $ }}
                      key: {{ $.Values.database.passwordKey }}
                {{- with .s3 }}
                - name: BACKUP_S3_NAME
                  value: {{ .name | quote }}
                - name: BACKUP_S3_ENDPOINT
                  value: {{ .endpoint | quote }}
                - name: BACKUP_S3_REGION
                  value: {{ .region | default "us-east-1" | quote }}
                - name: BACKUP_S3_BUCKET
                  value: {{ .bucket | quote }}
                - name: BACKUP_S3_PREFIX
                  value: {{ .prefix | default "" | quote }}
                - name: BACKUP_S3_PATH_STYLE
                  value: {{ .pathStyle | default false | quote }}
                - name: BACKUP_S3_STORAGE_CLASS
                  value: {{ .storageClass | default "" | quote }}
                - name: BACKUP_S3_ACCESS_KEY_ID
                  valueFrom:
                    secretKeyRef:
                      name: {{ .credentialsSecret }}
                      key: access-key-id
                - name: BACKUP_S3_SECRET_ACCESS_KEY
                  valueFrom:
                    secretKeyRef:
                      name: {{ .credentialsSecret }}
                      key: secret-access-key
                {{- if .caSecret }}
                # The store's private CA, trusted for the store's connections only (not the database's).
                - name: BACKUP_S3_CA_FILE
                  value: /etc/guardian/s3-ca/ca.crt
                {{- end }}
                {{- end }}
              resources:
                {{- toYaml $b.resources | nindent 16 }}
              securityContext:
                {{- toYaml $.Values.backend.securityContext | nindent 16 }}
              volumeMounts:
                - name: keyring
                  mountPath: /etc/guardian/keyring
                  readOnly: true
                {{- if .claim }}
                - name: backups
                  mountPath: /backups
                {{- else }}
                # The backup is written here before it is uploaded.
                - name: tmp
                  mountPath: /tmp
                {{- if .s3.caSecret }}
                - name: s3-ca
                  mountPath: /etc/guardian/s3-ca
                  readOnly: true
                {{- end }}
                {{- end }}
                {{- include "guardian.dbCAMount" $ | indent 16 }}
          volumes:
            {{- include "guardian.keyringVolume" $ | nindent 12 }}
            {{- include "guardian.dbCAVolume" $ | indent 12 }}
            {{- if .claim }}
            - name: backups
              persistentVolumeClaim:
                claimName: {{ .claim }}
            {{- else }}
            - name: tmp
              emptyDir: {}
            {{- if .s3.caSecret }}
            - name: s3-ca
              secret:
                secretName: {{ .s3.caSecret }}
                defaultMode: 0440
                items:
                  - { key: ca.crt, path: ca.crt }
            {{- end }}
            {{- end }}
          {{- with $.Values.backend.nodeSelector }}
          nodeSelector:
            {{- toYaml . | nindent 12 }}
          {{- end }}
          {{- with $.Values.backend.tolerations }}
          tolerations:
            {{- toYaml . | nindent 12 }}
          {{- end }}
{{- end -}}
