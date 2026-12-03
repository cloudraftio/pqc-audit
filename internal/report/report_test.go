package report

import (
	"bytes"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
)

var update = flag.Bool("update", false, "rewrite golden files")

func fixture(t *testing.T) Result {
	t.Helper()
	pol, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	file := func(p string, line int) []model.Location {
		return []model.Location{{Type: model.LocFile, Path: p, Line: line}}
	}
	assets := []model.Asset{
		{Kind: model.KindAlgorithm, Name: "Ciphers 3des-cbc", Algorithm: "3des-cbc", Usage: model.UsageEncryption, Confidence: model.ConfidenceMedium, Source: "fs", Context: "sshd", Locations: file("/etc/ssh/sshd_config", 4)},
		{Kind: model.KindProtocol, Name: "ssl_protocols TLSv1", Algorithm: "TLSv1", Confidence: model.ConfidenceMedium, Source: "fs", Context: "nginx", Locations: file("/etc/nginx/nginx.conf", 12)},
		{Kind: model.KindProtocol, Name: "SSH key exchange configuration", Algorithm: "SSH", Usage: model.UsageKeyExchange, Confidence: model.ConfidenceMedium, Source: "fs", Context: "sshd",
			Props: map[string]string{"pq_hybrid": "false"}, Locations: file("/etc/ssh/sshd_config", 3)},
		{Kind: model.KindProtocol, Name: "TLS endpoint shop.example.test:443", Algorithm: "TLS", Usage: model.UsageKeyExchange, Confidence: model.ConfidenceHigh, Source: "tls", Context: "tls",
			Props: map[string]string{"pq_hybrid": "false", "version": "TLSv1.3"}, Locations: []model.Location{{Type: model.LocEndpoint, Path: "shop.example.test:443"}}},
		{Kind: model.KindCertificate, Name: "certificate Example Root CA", Algorithm: "RSA", KeySize: 4096, Usage: model.UsageSignature, Confidence: model.ConfidenceHigh, Source: "k8s", Context: "x509", Identity: "aa",
			Cert:      &model.CertInfo{Subject: "CN=Example Root CA", Issuer: "CN=Example Root CA", NotAfter: time.Date(2041, 1, 1, 0, 0, 0, 0, time.UTC), SelfSigned: true, IsCA: true},
			Locations: []model.Location{{Type: model.LocK8s, Path: "ConfigMap/shop/ca#ca.crt"}, {Type: model.LocFile, Path: "/etc/ssl/ca.pem", Line: 1}}},
		{Kind: model.KindCertificate, Name: "certificate shop.example.test", Algorithm: "ECDSA", KeySize: 256, Curve: "P-256", Usage: model.UsageSignature, Confidence: model.ConfidenceHigh, Source: "k8s", Context: "x509", Identity: "bb",
			Cert:      &model.CertInfo{Subject: "CN=shop.example.test", Issuer: "CN=Example Root CA", NotAfter: time.Date(2027, 3, 1, 0, 0, 0, 0, time.UTC)},
			Locations: []model.Location{{Type: model.LocK8s, Path: "Secret/shop/web-tls#tls.crt", Detail: "serves shop.example.test"}}},
		{Kind: model.KindAlgorithm, Name: "MD5 in go source", Algorithm: "MD5", Usage: model.UsageHash, Confidence: model.ConfidenceLow, Source: "source", Context: "go",
			Locations: []model.Location{{Type: model.LocFile, Path: "cmd/app/cache.go", Line: 41, Detail: "sum := md5.Sum(key)"}}},
		{Kind: model.KindAlgorithm, Name: "RSA in java source", Algorithm: "RSA", Usage: model.UsageEncryption, Confidence: model.ConfidenceLow, Source: "source", Context: "java", Locations: file("src/Crypto.java", 20)},
		{Kind: model.KindAlgorithm, Name: "ECDH in go source", Algorithm: "ECDH", Usage: model.UsageKeyExchange, Confidence: model.ConfidenceLow, Source: "source", Context: "go", Locations: file("cmd/app/kex.go", 9)},
		{Kind: model.KindLibrary, Name: "Go toolchain 1.21", Confidence: model.ConfidenceHigh, Source: "source", Context: "go",
			Library: &model.LibraryInfo{Name: "Go toolchain", Version: "1.21", Ecosystem: "go"}, Props: map[string]string{"pqc_capable": "false"}, Locations: file("go.mod", 3)},
		{Kind: model.KindAlgorithm, Name: "KexAlgorithms sntrup761x25519-sha512", Algorithm: "sntrup761x25519-sha512", Usage: model.UsageKeyExchange, Confidence: model.ConfidenceMedium, Source: "fs", Context: "ssh", Locations: file("/etc/ssh/ssh_config", 2)},
		{Kind: model.KindAlgorithm, Name: "Ciphers aes256-gcm@openssh.com", Algorithm: "aes256-gcm@openssh.com", Usage: model.UsageEncryption, Confidence: model.ConfidenceMedium, Source: "fs", Context: "sshd", Locations: file("/etc/ssh/sshd_config", 4)},
	}
	r := Result{
		ToolVersion: "0.1.0-test", Generated: time.Date(2026, 12, 3, 10, 0, 0, 0, time.UTC),
		Targets:  []string{"fs:/etc", "source:.", "tls:shop.example.test:443", "k8s:https://cluster.example.test"},
		Policy:   PolicyInfo{Profile: pol.Profile, Verified: pol.Verified, DeprecateAfter: pol.Timeline.DeprecateAfter, DisallowAfter: pol.Timeline.DisallowAfter},
		Findings: pol.Evaluate(assets),
		Gaps:     []model.Gap{{Target: "/etc/ssl/private", Message: "not readable: permission denied"}},
	}
	for _, a := range assets {
		c := pol.Classify(a)
		r.Inventory = append(r.Inventory, InventoryItem{Asset: a, QuantumStatus: c.Status, NISTStatus: c.NIST})
	}
	for _, ru := range pol.Rules() {
		r.Rules = append(r.Rules, RuleInfo{ID: ru.ID, Title: ru.Title, Summary: strings.TrimSpace(ru.Summary), Severity: ru.Severity, Rationale: strings.TrimSpace(ru.Rationale), Help: strings.TrimSpace(ru.Remediation.Default)})
	}
	r.Summarize()
	return r
}

func TestGolden(t *testing.T) {
	r := fixture(t)
	for _, format := range Formats {
		var buf bytes.Buffer
		if err := Write(&buf, format, r); err != nil {
			t.Fatalf("%s: %v", format, err)
		}
		path := filepath.Join("testdata", "report."+format+".golden")
		if *update {
			os.MkdirAll("testdata", 0o755)
			if err := os.WriteFile(path, buf.Bytes(), 0o644); err != nil {
				t.Fatal(err)
			}
			continue
		}
		want, err := os.ReadFile(path)
		if err != nil {
			t.Fatalf("%s: %v (run go test ./internal/report -update)", format, err)
		}
		if !bytes.Equal(want, buf.Bytes()) {
			t.Errorf("%s output differs from %s (run with -update and review the diff)", format, path)
		}
		lower := strings.ToLower(buf.String())
		for _, banned := range []string{"compliant", "is quantum-safe", "are quantum-safe"} {
			if strings.Contains(lower, banned) {
				t.Errorf("%s report contains the phrase %q", format, banned)
			}
		}
	}
}

func TestSARIFStructure(t *testing.T) {
	var buf bytes.Buffer
	if err := Write(&buf, "sarif", fixture(t)); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Version string `json:"version"`
		Runs    []struct {
			Tool struct {
				Driver struct {
					Rules []struct {
						ID string `json:"id"`
					} `json:"rules"`
				} `json:"driver"`
			} `json:"tool"`
			Results []struct {
				RuleID    string `json:"ruleId"`
				Level     string `json:"level"`
				Locations []struct {
					Physical *struct {
						Artifact struct {
							URI string `json:"uri"`
						} `json:"artifactLocation"`
						Region *struct {
							StartLine int `json:"startLine"`
						} `json:"region"`
					} `json:"physicalLocation"`
					Logical []struct {
						Name string `json:"fullyQualifiedName"`
					} `json:"logicalLocations"`
				} `json:"locations"`
			} `json:"results"`
		} `json:"runs"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc.Version != "2.1.0" || len(doc.Runs) != 1 {
		t.Fatalf("version %q, %d runs", doc.Version, len(doc.Runs))
	}
	rules := map[string]bool{}
	for _, r := range doc.Runs[0].Tool.Driver.Rules {
		rules[r.ID] = true
	}
	var physical, logical int
	for _, res := range doc.Runs[0].Results {
		if !rules[res.RuleID] {
			t.Errorf("result uses undefined rule %s", res.RuleID)
		}
		if strings.HasPrefix(res.RuleID, "INF-") {
			t.Errorf("informational finding %s in SARIF", res.RuleID)
		}
		if len(res.Locations) != 1 {
			t.Errorf("%s: %d locations", res.RuleID, len(res.Locations))
			continue
		}
		if res.Locations[0].Physical != nil {
			physical++
		} else if len(res.Locations[0].Logical) == 1 {
			logical++
		}
	}
	if physical == 0 || logical == 0 {
		t.Errorf("want both file and logical locations, got %d/%d", physical, logical)
	}
}

func TestEmptyAndUnknownFormat(t *testing.T) {
	var buf bytes.Buffer
	r := Result{ToolVersion: "x", Targets: []string{"fs:/tmp"}}
	r.Summarize()
	for _, f := range Formats {
		buf.Reset()
		if err := Write(&buf, f, r); err != nil || buf.Len() == 0 {
			t.Errorf("%s with no findings: err=%v len=%d", f, err, buf.Len())
		}
	}
	if !strings.Contains(buf.String(), "No findings") {
		t.Error("markdown should say there are no findings")
	}
	if err := Write(&buf, "pdf", r); err == nil {
		t.Error("unknown format should be an error")
	}
	if sev, any := r.MaxSeverity(); any || sev != model.Info {
		t.Error("MaxSeverity on empty result")
	}
}

func TestHTMLEscapingAndCode(t *testing.T) {
	r := Result{ToolVersion: "x", Targets: []string{"fs:/tmp"}, Findings: []model.Finding{{
		RuleID: "CLS-001", Title: "Legacy <b>TLS</b>", Severity: model.Critical, Status: "broken",
		Rationale: "why", Remediation: "Set `ssl_protocols <TLSv1.2>;` now",
		References: []string{"Ref — https://example.test/doc", "plain ref"},
		Asset:      model.Asset{Name: "<script>alert(1)</script>", Locations: []model.Location{{Path: "/etc/x.conf", Line: 3}}},
	}}}
	r.Summarize()
	var buf bytes.Buffer
	if err := Write(&buf, "html", r); err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	for _, bad := range []string{"<script>alert", "<b>TLS</b>", "<TLSv1.2>"} {
		if strings.Contains(out, bad) {
			t.Errorf("unescaped %q in HTML", bad)
		}
	}
	for _, want := range []string{"<code>ssl_protocols &lt;TLSv1.2&gt;;</code>", `href="https://example.test/doc"`, "/etc/x.conf:3", "plain ref"} {
		if !strings.Contains(out, want) {
			t.Errorf("HTML missing %q", want)
		}
	}
}
