package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/zhaizhoux/helmvet/internal/analyzer"
	"github.com/zhaizhoux/helmvet/internal/report"
)

const version = "0.1.0"

var demoChart = []analyzer.ChartFile{
	{
		Path: "demo-chart/Chart.yaml",
		Content: `apiVersion: v1
name: legacy-api
version: v1-dev
dependencies:
  - name: postgresql
    version: "^15.0.0"
    repository: "http://charts.example.invalid"
`,
	},
	{
		Path: "demo-chart/values.yaml",
		Content: `image:
  repository: ghcr.io/example/legacy-api
  tag: latest
dbPassword: "demo-password-value-99"
securityContext:
  privileged: true
  runAsUser: 0
`,
	},
	{
		Path: "demo-chart/templates/deployment.yaml",
		Content: `apiVersion: extensions/v1beta1
kind: Deployment
metadata:
  name: legacy-api
spec:
  template:
    spec:
      automountServiceAccountToken: true
      containers:
        - name: app
          image: ghcr.io/example/legacy-api:latest
          env:
            - name: APP_ENV
              value: {{ .Values.env }}
`,
	},
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("helmvet", flag.ContinueOnError)
	fs.SetOutput(stderr)

	format := fs.String("format", "table", "Output format: table, json, sarif")
	failOn := fs.String("fail-on", "high", "Exit 1 on findings at or above severity: critical, high, medium, low, none")
	ignore := fs.String("ignore", "", "Comma-separated rule IDs to ignore (e.g. HV013,HV014)")
	listRules := fs.Bool("list-rules", false, "Print all built-in rules and exit")
	demo := fs.Bool("demo", false, "Run against a built-in insecure sample Helm chart")
	showVersion := fs.Bool("version", false, "Print version and exit")

	fs.Usage = func() {
		fmt.Fprintf(stderr, "helmvet %s — Zero-dependency offline security & supply-chain linter for Helm charts\n\n", version)
		fmt.Fprintf(stderr, "Usage:\n  helmvet [flags] [chart-dir|file|- ...]\n\nFlags:\n")
		fs.PrintDefaults()
		fmt.Fprintf(stderr, "\nExamples:\n  helmvet --demo\n  helmvet ./charts/\n  helmvet --format sarif --fail-on medium ./charts/myapp\n  cat values.yaml | helmvet -\n")
	}

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *showVersion {
		fmt.Fprintf(stdout, "helmvet %s\n", version)
		return 0
	}

	if *listRules {
		for _, r := range analyzer.Rules {
			cwe := r.CWE
			if cwe == "" {
				cwe = "-"
			}
			fmt.Fprintf(stdout, "%-5s %-8s %-15s %-8s %s\n", r.ID, strings.ToUpper(string(r.Severity)), r.Category, cwe, r.Title)
		}
		return 0
	}

	sev, ok := parseSeverity(*failOn)
	if !ok {
		fmt.Fprintf(stderr, "error: invalid --fail-on value %q (expected critical, high, medium, low, or none)\n", *failOn)
		return 2
	}

	ignoreMap := make(map[string]bool)
	for _, id := range strings.Split(*ignore, ",") {
		id = strings.ToUpper(strings.TrimSpace(id))
		if id != "" {
			ignoreMap[id] = true
		}
	}
	opts := analyzer.Options{Ignore: ignoreMap}

	var res analyzer.Result
	var err error

	switch {
	case *demo:
		res = analyzer.AnalyzeFiles(demoChart, true, opts)
		res.ChartsScanned = 1
	case fs.NArg() == 1 && fs.Arg(0) == "-":
		data, readErr := io.ReadAll(stdin)
		if readErr != nil {
			fmt.Fprintf(stderr, "error reading stdin: %v\n", readErr)
			return 2
		}
		res = analyzer.AnalyzeFiles([]analyzer.ChartFile{{Path: "stdin/values.yaml", Content: string(data)}}, false, opts)
	default:
		paths := fs.Args()
		if len(paths) == 0 {
			paths = []string{"."}
		}
		res, err = analyzer.AnalyzePaths(paths, opts)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 2
		}
	}

	switch strings.ToLower(strings.TrimSpace(*format)) {
	case "table":
		err = report.WriteTable(stdout, res)
	case "json":
		err = report.WriteJSON(stdout, res)
	case "sarif":
		err = report.WriteSARIF(stdout, res, version)
	default:
		fmt.Fprintf(stderr, "error: unsupported --format %q (expected table, json, or sarif)\n", *format)
		return 2
	}
	if err != nil {
		fmt.Fprintf(stderr, "error writing output: %v\n", err)
		return 2
	}

	if res.ShouldFail(sev) {
		return 1
	}
	return 0
}

func parseSeverity(s string) (analyzer.Severity, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "critical":
		return analyzer.SeverityCritical, true
	case "high":
		return analyzer.SeverityHigh, true
	case "medium":
		return analyzer.SeverityMedium, true
	case "low":
		return analyzer.SeverityLow, true
	case "none":
		return "", true
	default:
		return "", false
	}
}
