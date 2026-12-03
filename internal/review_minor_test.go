package internal_test

import (
	"bytes"
	"context"
	"strings"
	"testing"
	"time"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/cloudraftio/pqc-audit/internal/cbom"
	"github.com/cloudraftio/pqc-audit/internal/detect"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/report"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	fsscan "github.com/cloudraftio/pqc-audit/internal/scanner/fs"
	k8sscan "github.com/cloudraftio/pqc-audit/internal/scanner/k8s"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

func loadPolicy(t *testing.T) *policy.Policy {
	t.Helper()
	p, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func ruleSet(fs []model.Finding) map[string]model.Finding {
	m := map[string]model.Finding{}
	for _, f := range fs {
		m[f.RuleID] = f
	}
	return m
}

// M1: a self-signed leaf is not a trust anchor.
func TestM1_SelfSignedLeafIsNotTrustAnchor(t *testing.T) {
	leaf := model.Asset{Kind: model.KindCertificate, Name: "leaf", Algorithm: "RSA", KeySize: 2048, Usage: model.UsageSignature,
		Confidence: model.ConfidenceHigh, Cert: &model.CertInfo{SelfSigned: true, IsCA: false, NotAfter: time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)}}
	got := ruleSet(loadPolicy(t).Evaluate([]model.Asset{leaf}))
	if _, ok := got["PQC-009"]; ok {
		t.Error("self-signed leaf matched the trust-anchor rule")
	}
	if _, ok := got["PQC-004"]; !ok {
		t.Errorf("self-signed leaf should get PQC-004, got %v", got)
	}
}

// M2: static RSA key transport (PKCS#1 v1.5 in TLS) is disallowed.
func TestM2_RSAKeyTransportDisallowed(t *testing.T) {
	if c := loadPolicy(t).Classify(model.Asset{Algorithm: "RSA-KEX"}); c.NIST != "disallowed" {
		t.Errorf("RSA-KEX nist = %s", c.NIST)
	}
}

func cfgAlgs(conf, path string) map[string]bool {
	m := map[string]bool{}
	for _, a := range detect.ParseConfig([]byte(conf), model.Location{Type: model.LocFile, Path: path}, "fs") {
		m[a.Algorithm] = true
	}
	return m
}

// M3: later cipher-string removals apply, and TLS13- names are not static RSA.
func TestM3_CipherStrings(t *testing.T) {
	got := cfgAlgs("ssl_ciphers ECDHE-RSA-DES-CBC3-SHA:ECDHE-RSA-AES128-GCM-SHA256:RC4-SHA:-3DES:!RC4:!kRSA;\n", "/etc/nginx/nginx.conf")
	for _, bad := range []string{"3DES", "RC4", "RSA-KEX"} {
		if got[bad] {
			t.Errorf("%s reported despite being removed: %v", bad, got)
		}
	}
	if !got["AES-128-GCM"] {
		t.Errorf("kept suite missing: %v", got)
	}
	for _, p := range detect.CipherSuiteAlgorithms("TLS13-AES-256-GCM-SHA384") {
		if p.Algorithm == "RSA-KEX" {
			t.Error("TLS13 suite flagged as static RSA")
		}
	}
}

// M4: garbage DSA / OpenSSH key blocks are not reported as keys.
func TestM4_GarbageKeyBlocks(t *testing.T) {
	for _, typ := range []string{"DSA PRIVATE KEY", "OPENSSH PRIVATE KEY"} {
		in := "-----BEGIN " + typ + "-----\nAAAA\n-----END " + typ + "-----\n"
		if got := detect.ParsePEM([]byte(in), model.Location{Path: "k"}, "fs", "x509"); len(got) != 0 {
			t.Errorf("%s garbage produced %+v", typ, got)
		}
	}
}

// M5: DER certificates are found by content, not only by extension.
func TestM5_DERByContent(t *testing.T) {
	dir := t.TempDir()
	c := testutil.GenCert(t, "ecdsa", "der.test", time.Now().AddDate(1, 0, 0))
	writeFile(t, dir, "server.bin", string(c.DER))
	inv, _, _ := scanner.Run(context.Background(), []scanner.Scanner{fsscan.New(dir, nil)})
	if len(inv.Assets()) != 1 || inv.Assets()[0].Kind != model.KindCertificate {
		t.Errorf("DER certificate without a known extension not found: %+v", inv.Assets())
	}
}

// M6: only OpenSSL .cnf files are parsed as OpenSSL; crypto-policy submodules are read.
func TestM6_ConfigDetection(t *testing.T) {
	if got := cfgAlgs("[mysqld]\ncurves=5\nGroups = X25519\n", "/etc/mysql/my.cnf"); len(got) != 0 {
		t.Errorf("MySQL config parsed as OpenSSL: %v", got)
	}
	if got := cfgAlgs("openssl_conf = init\n[system_default_sect]\nMinProtocol = TLSv1\n", "/etc/pki/tls/custom.cnf"); !got["TLSv1"] {
		t.Errorf("OpenSSL config with another name not parsed: %v", got)
	}
	if got := cfgAlgs("DEFAULT:SHA1\n", "/etc/crypto-policies/config"); !got["SHA-1"] {
		t.Errorf("crypto-policy SHA1 submodule missed: %v", got)
	}
	if got := cfgAlgs("DEFAULT\n", "/etc/crypto-policies/config"); len(got) != 0 {
		t.Errorf("DEFAULT policy flagged: %v", got)
	}
}

// M7: cert-manager issuers annotate their CA secret, and cert-manager keys get cert-manager advice.
func TestM7_CertManager(t *testing.T) {
	ca := testutil.GenCert(t, "rsa2048", "internal-ca", time.Now().AddDate(10, 0, 0))
	kube := kubefake.NewSimpleClientset(&corev1.Secret{
		ObjectMeta: metav1.ObjectMeta{Namespace: "cert-manager", Name: "root-ca"}, Type: corev1.SecretTypeTLS,
		Data: map[string][]byte{"tls.crt": ca.CertPEM},
	})
	gvrs := map[schema.GroupVersionResource]string{
		{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}:       "CertificateList",
		{Group: "cert-manager.io", Version: "v1", Resource: "issuers"}:            "IssuerList",
		{Group: "cert-manager.io", Version: "v1", Resource: "clusterissuers"}:     "ClusterIssuerList",
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}: "GatewayList",
		{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}: "APIServiceList",
	}
	ci := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "cert-manager.io/v1", "kind": "ClusterIssuer",
		"metadata": map[string]any{"name": "internal"}, "spec": map[string]any{"ca": map[string]any{"secretName": "root-ca"}},
	}}
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), gvrs)
	if _, err := dyn.Resource(schema.GroupVersionResource{Group: "cert-manager.io", Version: "v1", Resource: "clusterissuers"}).
		Create(context.Background(), ci, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	inv, gaps, _ := scanner.Run(context.Background(), []scanner.Scanner{k8sscan.NewWithClients(kube, dyn, "", "")})
	found := false
	for _, a := range inv.Assets() {
		if a.Kind == model.KindCertificate && strings.Contains(a.Locations[0].Detail, "ClusterIssuer internal") {
			found = true
		}
	}
	if !found {
		t.Errorf("CA secret not annotated with its issuer: %+v gaps=%v", inv.Assets(), gaps)
	}

	key := model.Asset{Kind: model.KindKey, Name: "cm", Algorithm: "RSA", KeySize: 2048, Usage: model.UsageSignature, Context: "cert-manager", Confidence: model.ConfidenceMedium}
	f := loadPolicy(t).Evaluate([]model.Asset{key})
	if len(f) == 0 || !strings.Contains(f[0].Remediation, "privateKey") {
		t.Errorf("cert-manager key did not get cert-manager remediation: %+v", f)
	}
}

// M8: an unverified chain and the per-asset note are visible in human reports.
func TestM8_ReportsShowChainAndNote(t *testing.T) {
	pol := loadPolicy(t)
	assets := []model.Asset{
		{Kind: model.KindProtocol, Name: "TLS endpoint a:443", Algorithm: "TLS", Confidence: model.ConfidenceHigh, Context: "tls",
			Props: map[string]string{"pq_hybrid": "false", "chain_verified": "false"}, Locations: []model.Location{{Type: model.LocEndpoint, Path: "a:443"}}},
		{Kind: model.KindKey, Name: "RSA-1024 public key", Algorithm: "RSA", KeySize: 1024, Confidence: model.ConfidenceHigh, Locations: []model.Location{{Type: model.LocFile, Path: "k.pem"}}},
	}
	r := report.Result{Findings: pol.Evaluate(assets)}
	for _, ru := range pol.Rules() {
		r.Rules = append(r.Rules, report.RuleInfo{ID: ru.ID, Rationale: strings.TrimSpace(ru.Rationale)})
	}
	r.Summarize()
	for _, format := range []string{"table", "markdown"} {
		var buf bytes.Buffer
		if err := report.Write(&buf, format, r); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(buf.String(), "chain did not verify") {
			t.Errorf("%s: unverified chain not shown", format)
		}
		if format == "markdown" && !strings.Contains(buf.String(), "below the 2048-bit minimum") {
			t.Error("markdown: key-size note missing")
		}
	}
}

// M10: foreign parameterSetIdentifier is not a key size, and "none" is not NULL.
func TestM10_ForeignParameterSetAndNone(t *testing.T) {
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
	 {"type":"cryptographic-asset","name":"RSA-PSS","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature","parameterSetIdentifier":"256"}}},
	 {"type":"cryptographic-asset","name":"none","cryptoProperties":{"assetType":"algorithm"}}]}`
	assets, err := cbom.Decode(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range loadPolicy(t).Evaluate(assets) {
		if f.Severity == model.Critical {
			t.Errorf("%s got critical %s", f.Asset.Name, f.RuleID)
		}
	}
	if got := cfgAlgs("Ciphers none\n", "/etc/ssh/sshd_config"); !got["NULL"] {
		t.Errorf("sshd Ciphers none not mapped to NULL: %v", got)
	}
}

// M11: sshd advice does not tell users to replace RSA keys for ssh-rsa.
func TestM11_SSHRSAAdvice(t *testing.T) {
	a := model.Asset{Kind: model.KindAlgorithm, Algorithm: "ssh-rsa", Usage: model.UsageSignature, Context: "sshd", Confidence: model.ConfidenceMedium}
	f := loadPolicy(t).Evaluate([]model.Asset{a})
	if len(f) == 0 || !strings.Contains(f[0].Remediation, "rsa-sha2-512") || strings.Contains(f[0].Remediation, "replace any `ssh-rsa`") {
		t.Errorf("ssh-rsa advice: %+v", f)
	}
}
