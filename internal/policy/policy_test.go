package policy

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

func load(t *testing.T) *Policy {
	t.Helper()
	p, err := Load("")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestClassify(t *testing.T) {
	p := load(t)
	cases := []struct {
		alg    string
		bits   int
		status string
		nist   string
		cat    int
	}{
		{"RSA", 2048, StatusVulnerable, "approved", 0},
		{"RSA", 1024, StatusBroken, "disallowed", 0},
		{"ML-KEM-768", 0, StatusSafe, "approved", 3},
		{"X25519MLKEM768", 0, StatusHybrid, "approved", 3},
		{"sntrup761x25519-sha512@openssh.com", 0, StatusHybrid, "not-approved", 0},
		{"mlkem768x25519-sha256", 0, StatusHybrid, "approved", 3},
		{"ChaCha20-Poly1305", 0, StatusSafe, "not-approved", 5},
		{"chacha20-poly1305@openssh.com", 0, StatusSafe, "not-approved", 5},
		{"AES-128-GCM", 0, StatusSafe, "approved", 1},
		{"aes256-ctr", 0, StatusSafe, "approved", 5},
		{"aes256-gcm@openssh.com", 0, StatusSafe, "approved", 5},
		{"AES-256-XTS", 0, StatusSafe, "approved", 5},
		{"ssh-rsa", 0, StatusBroken, "disallowed", 0},
		{"curve25519-sha256@libssh.org", 0, StatusVulnerable, "not-approved", 0},
		{"prime256v1", 0, StatusVulnerable, "approved", 0},
		{"TLSv1", 0, StatusBroken, "disallowed", 0},
		{"Falcon-512", 0, StatusSafe, "pending", 0},
		{"frobnicate", 0, StatusUnknown, "", 0},
	}
	for _, tc := range cases {
		c := p.Classify(model.Asset{Algorithm: tc.alg, KeySize: tc.bits})
		if c.Status != tc.status || c.NIST != tc.nist || c.Category != tc.cat {
			t.Errorf("%s/%d: got %s/%s/cat%d, want %s/%s/cat%d", tc.alg, tc.bits, c.Status, c.NIST, c.Category, tc.status, tc.nist, tc.cat)
		}
	}
}

func cert(alg string, notAfter int, selfSigned bool, sigHash string) model.Asset {
	return model.Asset{
		Kind: model.KindCertificate, Name: "cert", Algorithm: alg, KeySize: 2048,
		Usage: model.UsageSignature, Confidence: model.ConfidenceHigh, Context: "x509",
		Cert:  &model.CertInfo{NotAfter: time.Date(notAfter, 6, 1, 0, 0, 0, 0, time.UTC), SelfSigned: selfSigned, IsCA: selfSigned},
		Props: map[string]string{"sig_hash": sigHash},
	}
}

func ruleIDs(fs []model.Finding) map[string]model.Severity {
	m := map[string]model.Severity{}
	for _, f := range fs {
		m[f.RuleID] = f.Severity
	}
	return m
}

func TestEvaluateSeverities(t *testing.T) {
	p := load(t)
	cases := []struct {
		name  string
		asset model.Asset
		want  map[string]model.Severity
	}{
		{"ecdh kex", model.Asset{Kind: model.KindAlgorithm, Algorithm: "ECDH", Usage: model.UsageKeyExchange, Confidence: model.ConfidenceHigh},
			map[string]model.Severity{"PQC-002": model.High}},
		{"rsa cert 2036", cert("RSA", 2036, false, "SHA-256"), map[string]model.Severity{"PQC-003": model.High}},
		{"rsa cert 2035", cert("RSA", 2035, false, "SHA-256"), map[string]model.Severity{"PQC-004": model.Medium}},
		{"rsa cert 2027", cert("RSA", 2027, false, "SHA-256"), map[string]model.Severity{"PQC-004": model.Medium}},
		{"sha1 leaf", cert("RSA", 2027, false, "SHA-1"), map[string]model.Severity{"CLS-002": model.Critical, "PQC-004": model.Medium}},
		{"sha1 self-signed root", cert("RSA", 2027, true, "SHA-1"), map[string]model.Severity{"PQC-009": model.Medium}},
		{"root valid to 2041", cert("RSA", 2041, true, "SHA-256"), map[string]model.Severity{"PQC-009": model.Medium}},
		{"md5 low confidence", model.Asset{Kind: model.KindAlgorithm, Algorithm: "MD5", Usage: model.UsageHash, Confidence: model.ConfidenceLow},
			map[string]model.Severity{"CLS-003": model.Medium}},
		{"md5 config", model.Asset{Kind: model.KindAlgorithm, Algorithm: "hmac-md5", Usage: model.UsageMAC, Confidence: model.ConfidenceMedium},
			map[string]model.Severity{"CLS-003": model.Critical}},
		{"tls1.0", model.Asset{Kind: model.KindProtocol, Algorithm: "TLSv1.0", Confidence: model.ConfidenceHigh},
			map[string]model.Severity{"CLS-001": model.Critical}},
		{"rsa key unknown usage", model.Asset{Kind: model.KindKey, Algorithm: "RSA", KeySize: 4096, Confidence: model.ConfidenceHigh},
			map[string]model.Severity{"PQC-005": model.Medium}},
		{"endpoint without hybrid", model.Asset{Kind: model.KindProtocol, Algorithm: "TLS", Confidence: model.ConfidenceHigh, Props: map[string]string{"pq_hybrid": "false"}},
			map[string]model.Severity{"PQC-001": model.High}},
		{"endpoint with hybrid", model.Asset{Kind: model.KindProtocol, Algorithm: "TLS", Confidence: model.ConfidenceHigh, Props: map[string]string{"pq_hybrid": "true"}},
			map[string]model.Severity{}},
		{"hybrid kex", model.Asset{Kind: model.KindAlgorithm, Algorithm: "X25519MLKEM768", Usage: model.UsageKeyExchange},
			map[string]model.Severity{"INF-001": model.Info}},
		{"sntrup", model.Asset{Kind: model.KindAlgorithm, Algorithm: "sntrup761x25519-sha512", Usage: model.UsageKeyExchange},
			map[string]model.Severity{"FIPS-001": model.Low, "INF-001": model.Info}},
		{"chacha", model.Asset{Kind: model.KindAlgorithm, Algorithm: "ChaCha20-Poly1305", Usage: model.UsageEncryption},
			map[string]model.Severity{"FIPS-002": model.Info}},
		{"aes-128", model.Asset{Kind: model.KindAlgorithm, Algorithm: "AES-128-GCM", Usage: model.UsageEncryption}, map[string]model.Severity{}},
		{"unknown", model.Asset{Kind: model.KindAlgorithm, Algorithm: "frobnicate"}, map[string]model.Severity{"INF-002": model.Info}},
		{"old library", model.Asset{Kind: model.KindLibrary, Name: "openssl", Props: map[string]string{"pqc_capable": "false"}},
			map[string]model.Severity{"PQC-006": model.Low}},
		{"keystore", model.Asset{Kind: model.KindKeystore, Name: "a.jks"}, map[string]model.Severity{"PQC-007": model.Low}},
	}
	for _, tc := range cases {
		got := ruleIDs(p.Evaluate([]model.Asset{tc.asset}))
		if len(got) != len(tc.want) {
			t.Errorf("%s: got %v, want %v", tc.name, got, tc.want)
			continue
		}
		for id, sev := range tc.want {
			if got[id] != sev {
				t.Errorf("%s: rule %s severity %v, want %v (all: %v)", tc.name, id, got[id], sev, got)
			}
		}
	}
}

func TestRemediationUsesContext(t *testing.T) {
	p := load(t)
	a := model.Asset{Kind: model.KindProtocol, Algorithm: "TLS", Context: "nginx", Props: map[string]string{"pq_hybrid": "false"}}
	f := p.Evaluate([]model.Asset{a})
	if len(f) != 1 || !containsStr(f[0].Remediation, "ssl_ecdh_curve") {
		t.Fatalf("want nginx remediation, got %+v", f)
	}
}

func containsStr(s, sub string) bool {
	return len(s) >= len(sub) && (len(sub) == 0 || indexOf(s, sub) >= 0)
}

func indexOf(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return i
		}
	}
	return -1
}

func TestPolicyIntegrity(t *testing.T) {
	p := load(t)
	if p.Timeline.DeprecateAfter != 2030 || p.Timeline.DisallowAfter != 2035 {
		t.Errorf("timeline = %+v", p.Timeline)
	}
	if p.Verified == "" || p.Profile != "nist" {
		t.Errorf("profile/verified missing: %q %q", p.Profile, p.Verified)
	}
	statuses := map[string]bool{StatusBroken: true, StatusWeak: true, StatusVulnerable: true, StatusHybrid: true, StatusSafe: true, StatusNeutral: true}
	nist := map[string]bool{"approved": true, "deprecated": true, "disallowed": true, "pending": true, "not-approved": true}
	for _, a := range p.Algorithms {
		if !statuses[a.Status] {
			t.Errorf("%s: bad status %q", a.Name, a.Status)
		}
		if !nist[a.NIST] {
			t.Errorf("%s: bad nist %q", a.Name, a.NIST)
		}
	}
	for _, r := range p.Rules() {
		if len(r.References) == 0 {
			t.Errorf("%s: no references", r.ID)
		}
		for _, k := range r.References {
			if _, ok := p.References[k]; !ok {
				t.Errorf("%s: undefined reference %s", r.ID, k)
			}
		}
		if r.Remediation.Default == "" || r.Rationale == "" || r.Title == "" || r.Class == "" {
			t.Errorf("%s: incomplete rule", r.ID)
		}
		for _, n := range r.Match.Algorithm {
			if _, ok := p.Lookup(n); !ok {
				t.Errorf("%s: match names unknown algorithm %s", r.ID, n)
			}
		}
	}
}

func TestOverlay(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overlay.yaml")
	overlay := `
timeline: {disallow_after: 2032}
disable: [PQC-007]
algorithms:
  - {name: Frobnicate, primitive: kem, status: quantum-safe, nist: not-approved}
rules:
  - id: PQC-004
    class: quantum
    title: Custom
    severity: low
    match: {kind: [certificate], status: [quantum-vulnerable]}
    rationale: r
    references: [IR8547]
    remediation: {default: d}
`
	if err := os.WriteFile(path, []byte(overlay), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := p.Rule("PQC-007"); ok {
		t.Error("PQC-007 should be disabled")
	}
	if c := p.Classify(model.Asset{Algorithm: "frobnicate"}); c.Status != StatusSafe {
		t.Errorf("overlay algorithm not merged: %+v", c)
	}
	if got := ruleIDs(p.Evaluate([]model.Asset{cert("RSA", 2027, false, "SHA-256")})); got["PQC-004"] != model.Low {
		t.Errorf("overlay severity not applied: %v", got)
	}
	if got := ruleIDs(p.Evaluate([]model.Asset{cert("RSA", 2033, false, "SHA-256")})); got["PQC-003"] != model.High {
		t.Errorf("overlay timeline not applied: %v", got)
	}
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Error("missing overlay should be an error")
	}
}
