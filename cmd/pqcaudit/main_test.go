package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

func write(t *testing.T, root, rel string, data []byte) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
}

func fixtureTree(t *testing.T) string {
	root := t.TempDir()
	weak := testutil.GenCert(t, "rsa1024", "legacy.test", time.Now().AddDate(1, 0, 0))
	write(t, root, "etc/ssl/legacy.pem", weak.CertPEM)
	write(t, root, "etc/ssh/sshd_config", []byte("KexAlgorithms curve25519-sha256\n"))
	write(t, root, "app/main.go", []byte("package main\n\nimport \"crypto/md5\"\n\nvar sum = md5.Sum(nil)\n"))
	write(t, root, "app/go.mod", []byte("module app\n\ngo 1.21\n"))
	return root
}

type jsonReport struct {
	Findings []struct {
		RuleID   string `json:"ruleId"`
		Severity string `json:"severity"`
		Asset    struct {
			Name string `json:"name"`
		} `json:"asset"`
	} `json:"findings"`
	Gaps []struct {
		Target string `json:"target"`
	} `json:"gaps"`
}

// runCLI invokes the command in-process and parses JSON output if present.
func runCLI(t *testing.T, args ...string) (int, jsonReport, string, string) {
	t.Helper()
	var stdout, stderr bytes.Buffer
	code := run(context.Background(), args, &stdout, &stderr)
	var rep jsonReport
	if strings.HasPrefix(strings.TrimSpace(stdout.String()), "{") {
		if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
			t.Fatalf("invalid JSON output: %v\n%s", err, stdout.String())
		}
	}
	return code, rep, stdout.String(), stderr.String()
}

func rules(r jsonReport) map[string]string {
	m := map[string]string{}
	for _, f := range r.Findings {
		m[f.RuleID+" "+f.Asset.Name] = f.Severity
	}
	return m
}

func TestScanEndToEnd(t *testing.T) {
	root := fixtureTree(t)
	cbomPath := filepath.Join(t.TempDir(), "cbom.json")
	code, rep, _, stderr := runCLI(t, "scan", "--fs", filepath.Join(root, "etc"), "--source", filepath.Join(root, "app"),
		"--format", "json", "--cbom", cbomPath, "--fail-on", "high")
	if code != exitFindings {
		t.Fatalf("exit code %d, want %d; stderr: %s", code, exitFindings, stderr)
	}
	got := rules(rep)
	want := map[string]string{
		"CLS-003 certificate legacy.test":        "critical", // 1024-bit RSA
		"PQC-001 SSH key exchange configuration": "high",
		"CLS-003 MD5 in go source":               "medium", // low confidence is capped
		"PQC-006 Go toolchain 1.21":              "low",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("finding %q: severity %q, want %q\nall: %v", k, got[k], v, got)
		}
	}

	// The CBOM, evaluated later, yields the same findings.
	code2, rep2, _, _ := runCLI(t, "evaluate", cbomPath, "--format", "json", "--fail-on", "high")
	if code2 != exitFindings {
		t.Errorf("evaluate exit code %d", code2)
	}
	got2 := rules(rep2)
	if len(got2) != len(got) {
		t.Errorf("evaluate gave %d findings, scan gave %d", len(got2), len(got))
	}
	for k, v := range got {
		if got2[k] != v {
			t.Errorf("evaluate: %q = %q, scan had %q", k, got2[k], v)
		}
	}

	if code, _, _, _ := runCLI(t, "scan", "--fs", filepath.Join(root, "etc"), "--cbom", "", "--format", "json"); code != exitOK {
		t.Errorf("exit code without --fail-on = %d", code)
	}
	if code, _, _, _ := runCLI(t, "scan", "--source", filepath.Join(root, "app"), "--cbom", "", "--format", "json", "--fail-on", "high"); code != exitOK {
		t.Errorf("low-confidence source findings must not trip --fail-on high, got exit %d", code)
	}
}

func TestOutputFormatsAndFile(t *testing.T) {
	root := fixtureTree(t)
	for _, format := range []string{"table", "markdown", "sarif", "html"} {
		out := filepath.Join(t.TempDir(), "report")
		code, _, stdout, stderr := runCLI(t, "scan", "--fs", root, "--cbom", "", "--format", format, "-o", out)
		if code != exitOK || stdout != "" {
			t.Errorf("%s: code=%d stdout=%q stderr=%s", format, code, stdout, stderr)
		}
		data, err := os.ReadFile(out)
		if err != nil || !bytes.Contains(data, []byte("CLS-003")) {
			t.Errorf("%s: report file missing expected finding (err=%v)", format, err)
		}
	}
}

func TestUsageErrors(t *testing.T) {
	cases := [][]string{
		{"scan"},
		{"scan", "--fs", ".", "--format", "pdf"},
		{"scan", "--fs", ".", "--fail-on", "severe"},
		{"scan", "--fs", ".", "--policy", "/nonexistent/policy.yaml"},
		{"evaluate"},
		{"evaluate", "/nonexistent/cbom.json"},
		{"policy", "show", "NOPE-1"},
		{"report"},
		{"report", "/nonexistent/findings.json"},
		{"report", "main.go"},
		{"bogus"},
		{"scan", "--tls", ""},
		{"scan", "--tls", ":8443"},
	}
	for _, args := range cases {
		if code, _, _, stderr := runCLI(t, args...); code != exitError || stderr == "" {
			t.Errorf("%v: code=%d stderr=%q, want exit 2 with a message", args, code, stderr)
		}
	}
}

func TestFailedTargetStillReportsOthers(t *testing.T) {
	root := fixtureTree(t)
	code, rep, _, stderr := runCLI(t, "scan", "--tls", "127.0.0.1:1", "--fs", filepath.Join(root, "etc"), "--cbom", "", "--format", "json")
	if code != exitError {
		t.Errorf("exit code %d, want %d (stderr %s)", code, exitError, stderr)
	}
	if len(rep.Gaps) != 1 || rep.Gaps[0].Target != "tls:127.0.0.1:1" {
		t.Errorf("gaps: %+v", rep.Gaps)
	}
	if _, ok := rules(rep)["CLS-003 certificate legacy.test"]; !ok {
		t.Error("filesystem findings missing after a failed TLS target")
	}
	// Findings at the threshold take precedence over the scan error.
	code, _, _, _ = runCLI(t, "scan", "--tls", "127.0.0.1:1", "--fs", filepath.Join(root, "etc"), "--cbom", "", "--format", "json", "--fail-on", "critical")
	if code != exitFindings {
		t.Errorf("exit code %d, want %d", code, exitFindings)
	}
}

func TestPolicyCommands(t *testing.T) {
	code, _, out, _ := runCLI(t, "policy", "list")
	if code != exitOK || !strings.Contains(out, "PQC-001") || !strings.Contains(out, "2035") {
		t.Errorf("policy list: code=%d out=%s", code, out)
	}
	code, _, out, _ = runCLI(t, "policy", "show", "pqc-001")
	if code != exitOK || !strings.Contains(out, "[nginx]") || !strings.Contains(out, "IR 8547") {
		t.Errorf("policy show: code=%d out=%s", code, out)
	}
	code, _, out, _ = runCLI(t, "policy", "list", "--algorithms")
	if code != exitOK || !strings.Contains(out, "ML-KEM-768") {
		t.Errorf("policy list --algorithms: code=%d", code)
	}
	if code, _, out, _ := runCLI(t, "version"); code != exitOK || !strings.Contains(out, "pqcaudit") {
		t.Errorf("version: %d %q", code, out)
	}
}

func TestReportFromJSON(t *testing.T) {
	root := fixtureTree(t)
	dir := t.TempDir()
	findings := filepath.Join(dir, "findings.json")
	if code, _, _, stderr := runCLI(t, "scan", "--fs", root, "--cbom", "", "--format", "json", "-o", findings); code != exitOK {
		t.Fatalf("scan: exit %d: %s", code, stderr)
	}
	out := filepath.Join(dir, "report.html")
	code, _, stdout, stderr := runCLI(t, "report", findings, "-o", out)
	if code != exitOK || stdout != "" {
		t.Fatalf("report: code=%d stdout=%q stderr=%s", code, stdout, stderr)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	html := string(data)
	for _, want := range []string{
		"<!doctype html>",
		"Urgent action needed",                   // verdict for a critical finding
		"Suggested fix",                          // remediation section
		"already broken with ordinary computers", // plain-language rule summary from the policy
		"certificate legacy.test",                // affected asset
		"What this report is about",              // background for non-specialists
	} {
		if !strings.Contains(html, want) {
			t.Errorf("HTML report missing %q", want)
		}
	}

	// Other formats work from the same JSON.
	code, _, stdout, _ = runCLI(t, "report", findings, "--format", "markdown")
	if code != exitOK || !strings.Contains(stdout, "# Post-quantum cryptography audit") {
		t.Errorf("markdown from JSON: code=%d", code)
	}
}
