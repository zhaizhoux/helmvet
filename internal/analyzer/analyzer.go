package analyzer

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Options controls rule suppression.
type Options struct {
	Ignore map[string]bool
}

// Result aggregates findings across all scanned Helm charts and files.
type Result struct {
	ChartsScanned int       `json:"charts_scanned"`
	FilesScanned  int       `json:"files_scanned"`
	Findings      []Finding `json:"findings"`
}

// Summary counts findings by severity.
type Summary struct {
	Critical int `json:"critical"`
	High     int `json:"high"`
	Medium   int `json:"medium"`
	Low      int `json:"low"`
	Total    int `json:"total"`
}

// Summarize counts findings by severity.
func (r Result) Summarize() Summary {
	var s Summary
	for _, f := range r.Findings {
		switch f.Severity {
		case SeverityCritical:
			s.Critical++
		case SeverityHigh:
			s.High++
		case SeverityMedium:
			s.Medium++
		case SeverityLow:
			s.Low++
		}
		s.Total++
	}
	return s
}

// ShouldFail reports whether any finding meets or exceeds failOn.
func (r Result) ShouldFail(failOn Severity) bool {
	threshold := SeverityRank(failOn)
	if threshold == 0 {
		return false
	}
	for _, f := range r.Findings {
		if SeverityRank(f.Severity) >= threshold {
			return true
		}
	}
	return false
}

// ChartFile represents an in-memory chart file for direct or demo scanning.
type ChartFile struct {
	Path    string
	Content string
}

// AnalyzePaths discovers Helm charts (Chart.yaml directories) or standalone chart YAML files and audits them.
func AnalyzePaths(paths []string, opts Options) (Result, error) {
	var chartDirs []string
	var standaloneFiles []string
	seenDir := make(map[string]bool)
	seenFile := make(map[string]bool)

	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			return Result{}, err
		}
		if !info.IsDir() {
			if !seenFile[p] {
				seenFile[p] = true
				standaloneFiles = append(standaloneFiles, p)
			}
			continue
		}
		err = filepath.WalkDir(p, func(path string, d os.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}
			if d.IsDir() {
				name := d.Name()
				if name == ".git" || name == "node_modules" || name == "vendor" {
					return filepath.SkipDir
				}
				return nil
			}
			if d.Name() == "Chart.yaml" || d.Name() == "Chart.yml" {
				dir := filepath.Dir(path)
				if !seenDir[dir] {
					seenDir[dir] = true
					chartDirs = append(chartDirs, dir)
				}
			}
			return nil
		})
		if err != nil {
			return Result{}, err
		}
	}

	sort.Strings(chartDirs)
	sort.Strings(standaloneFiles)

	var res Result
	for _, dir := range chartDirs {
		sub, err := analyzeChartDir(dir, opts)
		if err != nil {
			return Result{}, err
		}
		res.ChartsScanned += sub.ChartsScanned
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
	}

	for _, f := range standaloneFiles {
		data, err := os.ReadFile(f)
		if err != nil {
			return Result{}, err
		}
		sub := AnalyzeFiles([]ChartFile{{Path: f, Content: string(data)}}, false, opts)
		res.FilesScanned += sub.FilesScanned
		res.Findings = append(res.Findings, sub.Findings...)
	}

	sortFindings(res.Findings)
	return res, nil
}

func analyzeChartDir(dir string, opts Options) (Result, error) {
	var files []ChartFile
	hasHelmignore := false

	if _, err := os.Stat(filepath.Join(dir, ".helmignore")); err == nil {
		hasHelmignore = true
	}

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if d.IsDir() {
			if path != dir && (d.Name() == "charts" || d.Name() == ".git") {
				return filepath.SkipDir
			}
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ext == ".yaml" || ext == ".yml" {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files = append(files, ChartFile{Path: path, Content: string(data)})
		}
		return nil
	})
	if err != nil {
		return Result{}, err
	}

	res := AnalyzeFiles(files, !hasHelmignore, opts)
	res.ChartsScanned = 1
	return res, nil
}

// AnalyzeFiles audits an in-memory collection of Helm chart files (used by directory scan, stdin, and --demo).
func AnalyzeFiles(files []ChartFile, missingHelmignore bool, opts Options) Result {
	var res Result
	res.FilesScanned = len(files)

	var chartYAMLPath string
	valuesHasLimits := false
	for _, f := range files {
		base := filepath.Base(f.Path)
		if base == "Chart.yaml" || base == "Chart.yml" {
			chartYAMLPath = f.Path
		}
		if strings.HasPrefix(strings.ToLower(base), "values") {
			if strings.Contains(f.Content, "limits:") && (strings.Contains(f.Content, "memory:") || strings.Contains(f.Content, "cpu:")) {
				valuesHasLimits = true
			}
		}
	}

	for _, f := range files {
		fileIgnores, lineIgnores := parseIgnores(f.Content)
		emit := func(ruleID string, line int, msg string) {
			if opts.Ignore[ruleID] || fileIgnores[ruleID] || fileIgnores["*"] {
				return
			}
			if li := lineIgnores[line]; li != nil && (li[ruleID] || li["*"]) {
				return
			}
			if li := lineIgnores[line-1]; li != nil && (li[ruleID] || li["*"]) {
				return
			}
			rule, ok := GetRule(ruleID)
			if !ok {
				return
			}
			res.Findings = append(res.Findings, Finding{
				RuleID:   rule.ID,
				RuleName: rule.Name,
				Severity: rule.Severity,
				Category: rule.Category,
				CWE:      rule.CWE,
				File:     f.Path,
				Line:     line,
				Message:  msg,
				Fix:      rule.Fix,
			})
		}

		base := strings.ToLower(filepath.Base(f.Path))
		switch {
		case base == "chart.yaml" || base == "chart.yml":
			analyzeChartYAML(f.Content, emit)
		case strings.HasPrefix(base, "values"):
			analyzeValuesYAML(f.Content, emit)
		default:
			analyzeTemplateYAML(f.Content, valuesHasLimits, emit)
		}
	}

	if missingHelmignore && chartYAMLPath != "" && !opts.Ignore["HV013"] {
		rule, _ := GetRule("HV013")
		res.Findings = append(res.Findings, Finding{
			RuleID:   rule.ID,
			RuleName: rule.Name,
			Severity: rule.Severity,
			Category: rule.Category,
			CWE:      rule.CWE,
			File:     chartYAMLPath,
			Line:     1,
			Message:  "Chart directory is missing a .helmignore file",
			Fix:      rule.Fix,
		})
	}

	sortFindings(res.Findings)
	return res
}

var (
	secretKVRe      = regexp.MustCompile(`(?i)^\s*([a-z0-9_.-]*(password|passwd|secret|token|api[_-]?key|private[_-]?key|client[_-]?secret|access[_-]?key)[a-z0-9_.-]*)\s*:\s*(.+)$`)
	urlCredRe       = regexp.MustCompile(`(?i)[a-z][a-z0-9+.-]*://[^/\s:@]+:[^/\s@]+@`)
	privFlagRe      = regexp.MustCompile(`(?i)^\s*(privileged|hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation)\s*:\s*true\b`)
	runAsRootRe     = regexp.MustCompile(`(?i)^\s*(runAsUser\s*:\s*0\b|runAsNonRoot\s*:\s*false\b)`)
	dangerCapRe     = regexp.MustCompile(`(?i)\b(SYS_ADMIN|SYS_PTRACE|NET_ADMIN|SYS_MODULE|DAC_OVERRIDE|ALL)\b`)
	latestTagRe     = regexp.MustCompile(`(?i)^\s*tag\s*:\s*["']?(latest|)["']?\s*(#.*)?$`)
	latestImageRe   = regexp.MustCompile(`(?i)^\s*image\s*:\s*["']?[^\s"']+:latest["']?`)
	unquotedValRe   = regexp.MustCompile(`^\s*(value|secret|name)\s*:\s*\{\{-?\s*\.Values\.[A-Za-z0-9_.]+\s*-?\}\}\s*(#.*)?$`)
	depVersionRe    = regexp.MustCompile(`^\s*version\s*:\s*["']?([^"'\s#]+)["']?`)
	depRepoHTTPRe   = regexp.MustCompile(`(?i)^\s*repository\s*:\s*["']?http://`)
	deprecatedAPIRe = regexp.MustCompile(`(?i)^\s*apiVersion\s*:\s*(extensions/v1beta1|apps/v1beta1|apps/v1beta2|networking\.k8s\.io/v1beta1|batch/v1beta1|policy/v1beta1)\b`)
	semverRe        = regexp.MustCompile(`^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
)

func analyzeChartYAML(content string, emit func(string, int, string)) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	hasKubeVersion := false
	hasAppVersion := false
	inDeps := false

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}
		if strings.HasPrefix(raw, "dependencies:") {
			inDeps = true
			continue
		}
		if len(raw) > 0 && raw[0] != ' ' && raw[0] != '\t' && raw[0] != '-' {
			inDeps = false
		}

		if inDeps {
			if depRepoHTTPRe.MatchString(raw) {
				emit("HV006", lineNo, "Chart dependency uses unencrypted `http://` repository URL")
			}
			if m := depVersionRe.FindStringSubmatch(raw); m != nil {
				ver := m[1]
				if strings.ContainsAny(ver, "*^~><xX") {
					emit("HV006", lineNo, fmt.Sprintf("Chart dependency version %q is unpinned; pin an exact version", ver))
				}
			}
			continue
		}

		if strings.HasPrefix(trimmed, "apiVersion:") {
			val := strings.TrimSpace(strings.TrimPrefix(trimmed, "apiVersion:"))
			if strings.Trim(val, `"'`) == "v1" {
				emit("HV012", lineNo, "Chart.yaml uses deprecated `apiVersion: v1`; upgrade to `apiVersion: v2`")
			}
		}
		if strings.HasPrefix(trimmed, "kubeVersion:") {
			hasKubeVersion = true
		}
		if strings.HasPrefix(trimmed, "appVersion:") {
			hasAppVersion = true
		}
		if strings.HasPrefix(trimmed, "version:") {
			val := strings.Trim(strings.TrimSpace(strings.TrimPrefix(trimmed, "version:")), `"'`)
			if val != "" && !semverRe.MatchString(val) {
				emit("HV014", lineNo, fmt.Sprintf("Chart.yaml version %q is not valid SemVer 2.0", val))
			}
		}
	}

	if !hasKubeVersion || !hasAppVersion {
		var missing []string
		if !hasKubeVersion {
			missing = append(missing, "kubeVersion")
		}
		if !hasAppVersion {
			missing = append(missing, "appVersion")
		}
		emit("HV012", 1, fmt.Sprintf("Chart.yaml omits recommended metadata: %s", strings.Join(missing, ", ")))
	}
}

func analyzeValuesYAML(content string, emit func(string, int, string)) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	inImage := false
	inCapsAdd := false

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if strings.HasPrefix(trimmed, "image:") {
			inImage = true
		} else if len(raw) > 0 && raw[0] != ' ' && raw[0] != '\t' {
			inImage = false
		}
		if strings.HasPrefix(trimmed, "add:") {
			inCapsAdd = true
		} else if !strings.HasPrefix(trimmed, "-") && !strings.HasPrefix(trimmed, "add:") {
			inCapsAdd = false
		}

		checkCommonLines(raw, trimmed, lineNo, inImage, inCapsAdd, emit)
	}
}

func analyzeTemplateYAML(content string, valuesHasLimits bool, emit func(string, int, string)) {
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	kind := ""
	kindLine := 1
	inCapsAdd := false
	inRBACList := false

	for i, raw := range lines {
		lineNo := i + 1
		trimmed := strings.TrimSpace(raw)
		if trimmed == "" || strings.HasPrefix(trimmed, "#") {
			continue
		}

		if strings.HasPrefix(trimmed, "kind:") && kind == "" {
			kind = strings.TrimSpace(strings.TrimPrefix(trimmed, "kind:"))
			kindLine = lineNo
		}
		if deprecatedAPIRe.MatchString(raw) {
			emit("HV010", lineNo, fmt.Sprintf("Template uses deprecated Kubernetes %s", trimmed))
		}
		if strings.HasPrefix(trimmed, "add:") {
			inCapsAdd = true
		} else if !strings.HasPrefix(trimmed, "-") {
			inCapsAdd = false
		}
		if strings.HasPrefix(trimmed, "verbs:") || strings.HasPrefix(trimmed, "resources:") {
			inRBACList = true
			if strings.Contains(trimmed, `"*"`) || strings.Contains(trimmed, `'*'`) || strings.Contains(trimmed, `[*]`) {
				emit("HV008", lineNo, fmt.Sprintf("RBAC rule grants wildcard `*` in %s", trimmed))
			}
		} else if !strings.HasPrefix(trimmed, "-") {
			inRBACList = false
		}
		if inRBACList && (trimmed == `- "*"` || trimmed == `- '*'` || trimmed == `- *`) {
			emit("HV008", lineNo, "RBAC rule grants wildcard `*` access")
		}
		if strings.Contains(trimmed, "automountServiceAccountToken: true") {
			emit("HV008", lineNo, "automountServiceAccountToken: true mounts API credentials unnecessarily")
		}
		if unquotedValRe.MatchString(raw) {
			emit("HV005", lineNo, "Unquoted {{ .Values.* }} expression in YAML string field (use `| quote`)")
		}

		checkCommonLines(raw, trimmed, lineNo, false, inCapsAdd, emit)
	}

	isWorkload := kind == "Deployment" || kind == "StatefulSet" || kind == "DaemonSet" || kind == "Job" || kind == "CronJob"
	if isWorkload {
		if !strings.Contains(content, "securityContext:") {
			emit("HV007", kindLine, fmt.Sprintf("%s template does not define securityContext", kind))
		}
		if !strings.Contains(content, "resources:") && !valuesHasLimits {
			emit("HV009", kindLine, fmt.Sprintf("%s template does not configure container resources.limits", kind))
		}
		if (kind == "Deployment" || kind == "StatefulSet") &&
			(!strings.Contains(content, "livenessProbe:") || !strings.Contains(content, "readinessProbe:")) {
			emit("HV011", kindLine, fmt.Sprintf("%s template is missing livenessProbe or readinessProbe", kind))
		}
	}
}

func checkCommonLines(raw, trimmed string, lineNo int, inImage, inCapsAdd bool, emit func(string, int, string)) {
	// HV001: Hardcoded secrets
	if m := secretKVRe.FindStringSubmatch(raw); m != nil {
		key := m[1]
		val := strings.TrimSpace(stripInlineComment(m[3]))
		if isLiteralSecretValue(val) && !strings.Contains(strings.ToLower(key), "existingsecret") && !strings.Contains(strings.ToLower(key), "secretname") && !strings.Contains(strings.ToLower(key), "secretkey") {
			emit("HV001", lineNo, fmt.Sprintf("Hardcoded credential value assigned to %q", key))
		}
	} else if urlCredRe.MatchString(trimmed) && !strings.Contains(trimmed, "{{") {
		emit("HV001", lineNo, "Embedded credentials inside connection URL")
	}

	// HV002: Privileged / host namespace
	if m := privFlagRe.FindStringSubmatch(raw); m != nil {
		emit("HV002", lineNo, fmt.Sprintf("Insecure container privilege setting `%s: true`", m[1]))
	}

	// HV003: Root user or dangerous capabilities
	if runAsRootRe.MatchString(raw) {
		emit("HV003", lineNo, fmt.Sprintf("Container configured to run as root (`%s`)", trimmed))
	}
	if inCapsAdd && dangerCapRe.MatchString(trimmed) {
		capName := dangerCapRe.FindString(trimmed)
		emit("HV003", lineNo, fmt.Sprintf("Dangerous Linux capability %s added to container", capName))
	}

	// HV004: Mutable :latest or empty tag
	if latestImageRe.MatchString(raw) {
		emit("HV004", lineNo, fmt.Sprintf("Mutable `:latest` container image tag in `%s`", trimmed))
	} else if inImage && latestTagRe.MatchString(raw) {
		emit("HV004", lineNo, fmt.Sprintf("Mutable or empty image tag (`%s`) in values.yaml", trimmed))
	}
}

func stripInlineComment(v string) string {
	if idx := strings.Index(v, " #"); idx >= 0 {
		return v[:idx]
	}
	return v
}

func isLiteralSecretValue(v string) bool {
	if v == "" || v == "{}" || v == "[]" || strings.Contains(v, "{{") {
		return false
	}
	clean := strings.TrimSpace(strings.Trim(v, `"'`))
	lower := strings.ToLower(clean)
	switch lower {
	case "", "null", "~", "true", "false", "none", "changeme", "placeholder", "existing-secret":
		return false
	}
	if strings.HasPrefix(clean, "$") {
		return false
	}
	return true
}

func parseIgnores(content string) (map[string]bool, map[int]map[string]bool) {
	fileIg := make(map[string]bool)
	lineIg := make(map[int]map[string]bool)
	lines := strings.Split(strings.ReplaceAll(content, "\r\n", "\n"), "\n")
	for i, raw := range lines {
		idx := strings.IndexByte(raw, '#')
		if idx < 0 {
			continue
		}
		comment := raw[idx+1:]
		lower := strings.ToLower(comment)
		if pos := strings.Index(lower, "helmvet:ignore-file"); pos >= 0 {
			for _, id := range parseRuleIDs(comment[pos+len("helmvet:ignore-file"):]) {
				fileIg[id] = true
			}
			continue
		}
		if pos := strings.Index(lower, "helmvet:ignore"); pos >= 0 {
			ids := parseRuleIDs(comment[pos+len("helmvet:ignore"):])
			if len(ids) == 0 {
				ids = []string{"*"}
			}
			if lineIg[i+1] == nil {
				lineIg[i+1] = make(map[string]bool)
			}
			for _, id := range ids {
				lineIg[i+1][id] = true
			}
		}
	}
	return fileIg, lineIg
}

func parseRuleIDs(raw string) []string {
	raw = strings.TrimLeft(raw, ":= ")
	parts := strings.FieldsFunc(raw, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t'
	})
	var out []string
	for _, p := range parts {
		p = strings.ToUpper(strings.TrimSpace(p))
		if strings.HasPrefix(p, "HV") || p == "*" {
			out = append(out, p)
		}
	}
	return out
}

func sortFindings(findings []Finding) {
	sort.SliceStable(findings, func(i, j int) bool {
		if findings[i].File != findings[j].File {
			return findings[i].File < findings[j].File
		}
		ri, rj := SeverityRank(findings[i].Severity), SeverityRank(findings[j].Severity)
		if ri != rj {
			return ri > rj
		}
		if findings[i].Line != findings[j].Line {
			return findings[i].Line < findings[j].Line
		}
		return findings[i].RuleID < findings[j].RuleID
	})
}
