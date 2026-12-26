package analyzer

import (
	"os"
	"path/filepath"
	"testing"
)

func hasRule(findings []Finding, id string) bool {
	for _, f := range findings {
		if f.RuleID == id {
			return true
		}
	}
	return false
}

func TestHardenedChartZeroFindings(t *testing.T) {
	files := []ChartFile{
		{
			Path: "chart/Chart.yaml",
			Content: `apiVersion: v2
name: payments
version: 1.2.0
appVersion: "2.4.1"
kubeVersion: ">=1.28.0-0"
dependencies:
  - name: redis
    version: "18.6.1"
    repository: "https://charts.bitnami.com/bitnami"
`,
		},
		{
			Path: "chart/values.yaml",
			Content: `image:
  repository: ghcr.io/example/payments
  tag: "2.4.1"
existingSecret: "payments-creds"
resources:
  limits:
    cpu: 500m
    memory: 512Mi
`,
		},
		{
			Path: "chart/templates/deployment.yaml",
			Content: `apiVersion: apps/v1
kind: Deployment
metadata:
  name: payments
spec:
  template:
    spec:
      automountServiceAccountToken: false
      securityContext:
        runAsNonRoot: true
        runAsUser: 10001
      containers:
        - name: app
          image: "{{ .Values.image.repository }}:{{ .Values.image.tag }}"
          env:
            - name: MODE
              value: {{ .Values.mode | quote }}
          resources:
            {{- toYaml .Values.resources | nindent 12 }}
          livenessProbe:
            httpGet:
              path: /healthz
              port: 8080
          readinessProbe:
            httpGet:
              path: /readyz
              port: 8080
`,
		},
	}

	res := AnalyzeFiles(files, false, Options{})
	if len(res.Findings) != 0 {
		t.Fatalf("expected 0 findings for hardened chart, got %d: %+v", len(res.Findings), res.Findings)
	}
}

func TestInsecureChartTriggersAll14Rules(t *testing.T) {
	files := []ChartFile{
		{
			Path: "bad/Chart.yaml",
			Content: `apiVersion: v1
name: legacy
version: v1-beta
dependencies:
  - name: db
    version: "^1.0.0"
    repository: "http://charts.example.invalid"
`,
		},
		{
			Path: "bad/values.yaml",
			Content: `image:
  repository: nginx
  tag: latest
dbPassword: "demo-password-value-99"
securityContext:
  privileged: true
  runAsUser: 0
  capabilities:
    add:
      - SYS_ADMIN
`,
		},
		{
			Path: "bad/templates/deploy.yaml",
			Content: `apiVersion: extensions/v1beta1
kind: Deployment
metadata:
  name: web
spec:
  template:
    spec:
      automountServiceAccountToken: true
      containers:
        - name: web
          image: nginx:latest
          env:
            - name: APP_ENV
              value: {{ .Values.env }}
`,
		},
		{
			Path: "bad/templates/rbac.yaml",
			Content: `apiVersion: rbac.authorization.k8s.io/v1
kind: ClusterRole
rules:
  - apiGroups: [""]
    resources: ["*"]
    verbs: ["*"]
`,
		},
	}

	res := AnalyzeFiles(files, true, Options{})
	want := []string{
		"HV001", "HV002", "HV003", "HV004", "HV005", "HV006", "HV007",
		"HV008", "HV009", "HV010", "HV011", "HV012", "HV013", "HV014",
	}
	for _, id := range want {
		if !hasRule(res.Findings, id) {
			t.Errorf("expected rule %s to trigger; findings=%+v", id, res.Findings)
		}
	}
}

func TestChartDirectoryDiscoveryAndIgnores(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, ".helmignore"), []byte(".git/\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	chartYAML := `apiVersion: v2
name: demo
version: 1.0.0
appVersion: "1.0.0"
kubeVersion: ">=1.28.0"
`
	if err := os.WriteFile(filepath.Join(dir, "Chart.yaml"), []byte(chartYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	valuesYAML := "dbPassword: \"demo-secret\" # helmvet:ignore HV001\n"
	if err := os.WriteFile(filepath.Join(dir, "values.yaml"), []byte(valuesYAML), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := AnalyzePaths([]string{dir}, Options{})
	if err != nil {
		t.Fatalf("AnalyzePaths: %v", err)
	}
	if res.ChartsScanned != 1 || len(res.Findings) != 0 {
		t.Fatalf("expected 1 chart and 0 findings, got %+v", res)
	}
}
