# helmvet

Zero-dependency offline static security, template-safety, and supply-chain linter for **Helm charts** (`Chart.yaml`, `values.yaml`, `templates/*.yaml`, `.helmignore`) — single Go binary with Table, JSON, and SARIF 2.1.0 output, no `helm` CLI or Kubernetes cluster required.

[中文文档](README_CN.md)

## Why helmvet?

`helm lint` validates chart structure, not production security or supply-chain hygiene. Unquoted `{{ .Values.* }}` template injection, hardcoded secrets in `values.yaml`, `:latest` image tags, `privileged: true`, unpinned `^` dependencies over `http://`, wildcard RBAC, and missing `.helmignore` pass `helm lint` without error. `helmvet` catches all 14 classes offline in CI.

- **Zero dependencies**: Single Go 1.22+ binary — runs anywhere without `helm`, `kubectl`, or a cluster.
- **14 Helm chart security & reliability rules (`HV001`–`HV014`)**: Detects hardcoded `values.yaml` secrets, privileged/host-namespace pods, UID 0 & dangerous Linux capabilities, `:latest` / empty image tags, unquoted `{{ .Values.* }}` YAML injection, unpinned/`http://` chart dependencies, missing `securityContext`, wildcard RBAC & `automountServiceAccountToken`, missing `resources.limits`, deprecated Kubernetes APIs, missing probes, incomplete `Chart.yaml`, missing `.helmignore`, and non-SemVer chart versions.
- **Inline suppressions & CI-native output**: Supports `# helmvet:ignore HV001`, `# helmvet:ignore-file HV013`, Table, JSON, and **SARIF 2.1.0** with CWE tags.

## Install

```bash
go install github.com/zhaizhoux/helmvet/cmd/helmvet@latest
```

Or build from source:

```bash
git clone https://github.com/zhaizhoux/helmvet.git
cd helmvet
go build -o helmvet ./cmd/helmvet
```

## Quick Start

```bash
helmvet --demo
helmvet ./charts/
helmvet --format sarif --fail-on medium ./charts/myapp > helmvet.sarif
cat values.yaml | helmvet -
```

### Real CLI Output (`helmvet --demo --fail-on none`)

```text
HIGH     HV006 demo-chart/Chart.yaml:6  Chart dependency version "^15.0.0" is unpinned; pin an exact version
         fix: Pin exact dependency versions (e.g. `1.4.2`) and use `https://` or `oci://` repositories in Chart.yaml.
HIGH     HV006 demo-chart/Chart.yaml:7  Chart dependency uses unencrypted `http://` repository URL
         fix: Pin exact dependency versions (e.g. `1.4.2`) and use `https://` or `oci://` repositories in Chart.yaml.
MEDIUM   HV012 demo-chart/Chart.yaml:1  Chart.yaml uses deprecated `apiVersion: v1`; upgrade to `apiVersion: v2`
         fix: Use `apiVersion: v2` and declare both `appVersion` and `kubeVersion` in Chart.yaml.
MEDIUM   HV012 demo-chart/Chart.yaml:1  Chart.yaml omits recommended metadata: kubeVersion, appVersion
         fix: Use `apiVersion: v2` and declare both `appVersion` and `kubeVersion` in Chart.yaml.
LOW      HV013 demo-chart/Chart.yaml:1  Chart directory is missing a .helmignore file
         fix: Add a .helmignore file excluding .git/, .env*, *.swp, and local test artifacts.
LOW      HV014 demo-chart/Chart.yaml:3  Chart.yaml version "v1-dev" is not valid SemVer 2.0
         fix: Set `version` in Chart.yaml to a valid SemVer 2.0 string (e.g. `1.2.0`).
CRITICAL HV004 demo-chart/templates/deployment.yaml:11  Mutable `:latest` container image tag in `image: ghcr.io/example/legacy-api:latest`
         fix: Pin container images to an immutable version tag or sha256 digest.
HIGH     HV007 demo-chart/templates/deployment.yaml:2  Deployment template does not define securityContext
         fix: Configure pod/container securityContext with runAsNonRoot: true, readOnlyRootFilesystem: true, and capabilities.drop: [ALL].
HIGH     HV009 demo-chart/templates/deployment.yaml:2  Deployment template does not configure container resources.limits
         fix: Define explicit resources.requests and resources.limits in values.yaml and wire them in workload templates.
HIGH     HV008 demo-chart/templates/deployment.yaml:8  automountServiceAccountToken: true mounts API credentials unnecessarily
         fix: Scope RBAC rules to minimal verbs/resources and set automountServiceAccountToken: false where API access is unnecessary.
HIGH     HV005 demo-chart/templates/deployment.yaml:14  Unquoted {{ .Values.* }} expression in YAML string field (use `| quote`)
         fix: Pipe string template values through `| quote` (e.g. `value: {{ .Values.env.mode | quote }}`).
MEDIUM   HV010 demo-chart/templates/deployment.yaml:1  Template uses deprecated Kubernetes apiVersion: extensions/v1beta1
         fix: Migrate manifests to stable GA API versions (apps/v1, networking.k8s.io/v1, batch/v1, policy/v1).
MEDIUM   HV011 demo-chart/templates/deployment.yaml:2  Deployment template is missing livenessProbe or readinessProbe
         fix: Configure both readinessProbe and livenessProbe on Deployment and StatefulSet templates.
CRITICAL HV004 demo-chart/values.yaml:3  Mutable or empty image tag (`tag: latest`) in values.yaml
         fix: Pin container images to an immutable version tag or sha256 digest.
CRITICAL HV001 demo-chart/values.yaml:4  Hardcoded credential value assigned to "dbPassword"
         fix: Leave default secret values empty and reference an existing Kubernetes Secret via existingSecret / valueFrom.secretKeyRef.
CRITICAL HV002 demo-chart/values.yaml:6  Insecure container privilege setting `privileged: true`
         fix: Disable privileged/host* flags and set allowPrivilegeEscalation: false in securityContext.
CRITICAL HV003 demo-chart/values.yaml:7  Container configured to run as root (`runAsUser: 0`)
         fix: Set runAsNonRoot: true with a non-zero UID and drop ALL capabilities.

Summary: 1 chart(s), 3 file(s) scanned, 17 issue(s) (critical=5 high=6 medium=4 low=2)
```

## Rules (`helmvet --list-rules`)

| ID | Severity | Category | CWE | Check |
| --- | --- | --- | --- | --- |
| `HV001` | CRITICAL | secrets | CWE-798 | Hardcoded credential or secret in `values.yaml` or template |
| `HV002` | CRITICAL | privilege | CWE-250 | Privileged container, `allowPrivilegeEscalation`, or host namespace enabled |
| `HV003` | CRITICAL | privilege | CWE-250 | Container runs as UID 0 or adds dangerous Linux capabilities |
| `HV004` | CRITICAL | supply-chain | CWE-829 | Mutable `:latest` or empty image tag in `values.yaml` or template |
| `HV005` | HIGH | template-safety | CWE-74 | Unquoted `{{ .Values.* }}` expression in YAML string field |
| `HV006` | HIGH | supply-chain | CWE-1104 | Unpinned dependency version range or plaintext `http://` repository in `Chart.yaml` |
| `HV007` | HIGH | privilege | CWE-250 | Workload template lacks `securityContext` hardening |
| `HV008` | HIGH | rbac | CWE-284 | Overly permissive RBAC wildcard (`*`) or `automountServiceAccountToken: true` |
| `HV009` | HIGH | reliability | CWE-400 | Workload template or `values.yaml` missing `resources.limits` |
| `HV010` | MEDIUM | compatibility | CWE-477 | Deprecated or removed Kubernetes `apiVersion` used in template |
| `HV011` | MEDIUM | reliability | - | Workload template missing `livenessProbe` or `readinessProbe` |
| `HV012` | MEDIUM | hygiene | - | `Chart.yaml` uses legacy `apiVersion: v1` or omits `kubeVersion`/`appVersion` |
| `HV013` | LOW | hygiene | - | Helm chart directory is missing `.helmignore` |
| `HV014` | LOW | hygiene | - | `Chart.yaml` version is not valid SemVer 2.0 |

## License

MIT
