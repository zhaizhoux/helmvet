package analyzer

// Severity represents the impact level of a helmvet finding.
type Severity string

const (
	SeverityCritical Severity = "critical"
	SeverityHigh     Severity = "high"
	SeverityMedium   Severity = "medium"
	SeverityLow      Severity = "low"
)

// SeverityRank orders severities from critical (4) down to low (1).
func SeverityRank(s Severity) int {
	switch s {
	case SeverityCritical:
		return 4
	case SeverityHigh:
		return 3
	case SeverityMedium:
		return 2
	case SeverityLow:
		return 1
	default:
		return 0
	}
}

// Rule describes a built-in Helm chart security or reliability check.
type Rule struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Severity    Severity `json:"severity"`
	Category    string   `json:"category"`
	CWE         string   `json:"cwe,omitempty"`
	Title       string   `json:"title"`
	Description string   `json:"description"`
	Fix         string   `json:"fix"`
}

// Finding represents a single issue detected in a Helm chart file.
type Finding struct {
	RuleID   string   `json:"rule_id"`
	RuleName string   `json:"rule_name"`
	Severity Severity `json:"severity"`
	Category string   `json:"category"`
	CWE      string   `json:"cwe,omitempty"`
	File     string   `json:"file"`
	Line     int      `json:"line"`
	Message  string   `json:"message"`
	Fix      string   `json:"fix"`
}

// Rules is the canonical catalog of all 14 helmvet rules.
var Rules = []Rule{
	{
		ID:          "HV001",
		Name:        "hardcoded-values-secret",
		Severity:    SeverityCritical,
		Category:    "secrets",
		CWE:         "CWE-798",
		Title:       "Hardcoded credential or secret in values.yaml or template",
		Description: "Default secrets committed to values.yaml or Helm templates are packaged into chart archives and exposed to anyone reading release metadata.",
		Fix:         "Leave default secret values empty and reference an existing Kubernetes Secret via existingSecret / valueFrom.secretKeyRef.",
	},
	{
		ID:          "HV002",
		Name:        "privileged-or-host-namespace",
		Severity:    SeverityCritical,
		Category:    "privilege",
		CWE:         "CWE-250",
		Title:       "Privileged container, allowPrivilegeEscalation, or host namespace enabled",
		Description: "Setting privileged: true, allowPrivilegeEscalation: true, hostNetwork: true, hostPID: true, or hostIPC: true enables container breakout.",
		Fix:         "Disable privileged/host* flags and set allowPrivilegeEscalation: false in securityContext.",
	},
	{
		ID:          "HV003",
		Name:        "root-user-or-dangerous-capability",
		Severity:    SeverityCritical,
		Category:    "privilege",
		CWE:         "CWE-250",
		Title:       "Container runs as UID 0 or adds dangerous Linux capabilities",
		Description: "Setting runAsUser: 0, runAsNonRoot: false, or adding SYS_ADMIN/SYS_PTRACE/NET_ADMIN/ALL capabilities grants excessive host privileges.",
		Fix:         "Set runAsNonRoot: true with a non-zero UID and drop ALL capabilities.",
	},
	{
		ID:          "HV004",
		Name:        "mutable-image-tag",
		Severity:    SeverityCritical,
		Category:    "supply-chain",
		CWE:         "CWE-829",
		Title:       "Mutable `:latest` or empty image tag in values.yaml or template",
		Description: "Using `latest` or an unpinned image tag makes Helm rollouts non-deterministic and vulnerable to upstream image tampering.",
		Fix:         "Pin container images to an immutable version tag or sha256 digest.",
	},
	{
		ID:          "HV005",
		Name:        "unquoted-template-value",
		Severity:    SeverityHigh,
		Category:    "template-safety",
		CWE:         "CWE-74",
		Title:       "Unquoted {{ .Values.* }} expression in YAML string field",
		Description: "Interpolating {{ .Values.* }} directly into env values or annotations without `| quote` allows YAML type coercion (e.g. `yes`/`123`) and template injection.",
		Fix:         "Pipe string template values through `| quote` (e.g. `value: {{ .Values.env.mode | quote }}`).",
	},
	{
		ID:          "HV006",
		Name:        "unpinned-or-http-chart-dependency",
		Severity:    SeverityHigh,
		Category:    "supply-chain",
		CWE:         "CWE-1104",
		Title:       "Unpinned dependency version range or plaintext http:// repository in Chart.yaml",
		Description: "Wildcard dependency constraints (`*`, `>=`, `^`, `~`) or unencrypted `http://` chart repositories enable supply-chain drift and MITM attacks.",
		Fix:         "Pin exact dependency versions (e.g. `1.4.2`) and use `https://` or `oci://` repositories in Chart.yaml.",
	},
	{
		ID:          "HV007",
		Name:        "missing-security-context",
		Severity:    SeverityHigh,
		Category:    "privilege",
		CWE:         "CWE-250",
		Title:       "Workload template lacks securityContext hardening (runAsNonRoot / readOnlyRootFilesystem)",
		Description: "Deployments, StatefulSets, DaemonSets, and Jobs without securityContext run with default writable root filesystems and potentially UID 0.",
		Fix:         "Configure pod/container securityContext with runAsNonRoot: true, readOnlyRootFilesystem: true, and capabilities.drop: [ALL].",
	},
	{
		ID:          "HV008",
		Name:        "overly-permissive-rbac",
		Severity:    SeverityHigh,
		Category:    "rbac",
		CWE:         "CWE-284",
		Title:       "Overly permissive RBAC wildcard (`*`) or automountServiceAccountToken enabled",
		Description: "Granting `*` verbs/resources in Role/ClusterRole or mounting service account tokens unnecessarily amplifies pod compromise.",
		Fix:         "Scope RBAC rules to minimal verbs/resources and set automountServiceAccountToken: false where API access is unnecessary.",
	},
	{
		ID:          "HV009",
		Name:        "missing-resource-limits",
		Severity:    SeverityHigh,
		Category:    "reliability",
		CWE:         "CWE-400",
		Title:       "Workload template or values.yaml missing resources.limits",
		Description: "Containers without CPU/memory limits can starve neighboring workloads and trigger cluster-wide OOM evictions.",
		Fix:         "Define explicit resources.requests and resources.limits in values.yaml and wire them in workload templates.",
	},
	{
		ID:          "HV010",
		Name:        "deprecated-k8s-api",
		Severity:    SeverityMedium,
		Category:    "compatibility",
		CWE:         "CWE-477",
		Title:       "Deprecated or removed Kubernetes apiVersion used in template",
		Description: "Legacy API versions (extensions/v1beta1, apps/v1beta1, networking.k8s.io/v1beta1, batch/v1beta1, policy/v1beta1) fail on modern Kubernetes clusters.",
		Fix:         "Migrate manifests to stable GA API versions (apps/v1, networking.k8s.io/v1, batch/v1, policy/v1).",
	},
	{
		ID:          "HV011",
		Name:        "missing-health-probes",
		Severity:    SeverityMedium,
		Category:    "reliability",
		Title:       "Workload template missing livenessProbe or readinessProbe",
		Description: "Without readinessProbe and livenessProbe, Kubernetes routes traffic to unready pods and cannot auto-heal deadlocked containers.",
		Fix:         "Configure both readinessProbe and livenessProbe on Deployment and StatefulSet templates.",
	},
	{
		ID:          "HV012",
		Name:        "chart-metadata-incomplete",
		Severity:    SeverityMedium,
		Category:    "hygiene",
		Title:       "Chart.yaml uses legacy apiVersion v1 or omits kubeVersion/appVersion",
		Description: "Omitting kubeVersion or appVersion makes chart compatibility opaque during upgrades; apiVersion v1 is deprecated in Helm v3+.",
		Fix:         "Use `apiVersion: v2` and declare both `appVersion` and `kubeVersion` in Chart.yaml.",
	},
	{
		ID:          "HV013",
		Name:        "missing-helmignore",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Helm chart directory is missing .helmignore",
		Description: "Without .helmignore, `helm package` can accidentally bundle .git history, local .env files, or test fixtures into the chart archive.",
		Fix:         "Add a .helmignore file excluding .git/, .env*, *.swp, and local test artifacts.",
	},
	{
		ID:          "HV014",
		Name:        "non-semver-chart-version",
		Severity:    SeverityLow,
		Category:    "hygiene",
		Title:       "Chart.yaml version is not valid SemVer 2.0",
		Description: "Helm requires strict SemVer 2.0 chart versions for deterministic dependency resolution and registry publishing.",
		Fix:         "Set `version` in Chart.yaml to a valid SemVer 2.0 string (e.g. `1.2.0`).",
	},
}

var ruleByID = func() map[string]Rule {
	m := make(map[string]Rule, len(Rules))
	for _, r := range Rules {
		m[r.ID] = r
	}
	return m
}()

// GetRule returns a rule definition by ID.
func GetRule(id string) (Rule, bool) {
	r, ok := ruleByID[id]
	return r, ok
}
