// Package internal_test holds regression tests for defects found in the v1
// whole-codebase review. Each test names the finding it pins.
package internal_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	dynfake "k8s.io/client-go/dynamic/fake"
	kubefake "k8s.io/client-go/kubernetes/fake"
	clienttesting "k8s.io/client-go/testing"

	"github.com/cloudraftio/pqc-audit/internal/cbom"
	"github.com/cloudraftio/pqc-audit/internal/detect"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	fsscan "github.com/cloudraftio/pqc-audit/internal/scanner/fs"
	k8sscan "github.com/cloudraftio/pqc-audit/internal/scanner/k8s"
	"github.com/cloudraftio/pqc-audit/internal/scanner/source"
	"github.com/cloudraftio/pqc-audit/internal/scanner/tlsprobe"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

func writeFile(t *testing.T, dir, name, body string) string {
	t.Helper()
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// C1: a public key whose OID has nine short arcs must not panic.
func TestC1_ShortOIDDoesNotPanic(t *testing.T) {
	pemData := "-----BEGIN PUBLIC KEY-----\nMBAwCgYIKgMEBQYHCAkDAgD/\n-----END PUBLIC KEY-----\n"
	got := detect.ParsePEM([]byte(pemData), model.Location{Type: model.LocFile, Path: "x"}, "fs", "x509")
	if len(got) != 1 || !strings.HasPrefix(got[0].Algorithm, "OID ") {
		t.Fatalf("want one asset with an OID algorithm, got %+v", got)
	}
	// And a scanner that panics on one file still reports the rest.
	dir := t.TempDir()
	writeFile(t, dir, "bad.pem", pemData)
	inv, _, failed := scanner.Run(context.Background(), []scanner.Scanner{fsscan.New(dir, nil)})
	if failed || len(inv.Assets()) != 1 {
		t.Fatalf("failed=%v assets=%d", failed, len(inv.Assets()))
	}
}

// C2: source snippets must never carry string literals (secrets) into output.
func TestC2_SourceSnippetsDoNotLeakSecrets(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "a.py", "import hmac, hashlib\nmac = hmac.new(b\"sk_live_SUPERSECRET\", msg, hashlib.md5)\nh = hashlib.md5(b'sk_live_SUPERSECRET')\n")
	inv, _, _ := scanner.Run(context.Background(), []scanner.Scanner{source.New(dir, nil)})
	assets := inv.Assets()
	if len(assets) == 0 {
		t.Fatal("md5 use not detected")
	}
	js, _ := json.Marshal(assets)
	var buf bytes.Buffer
	if err := cbom.Encode(&buf, assets, cbom.Meta{}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(js), "SUPERSECRET") || strings.Contains(buf.String(), "SUPERSECRET") {
		t.Fatal("string literal from source leaked into assets or CBOM")
	}
}

func certAssets(t *testing.T, notAfter time.Time) []model.Asset {
	c := testutil.GenCert(t, "rsa2048", "x.test", notAfter)
	return detect.ParsePEM(c.CertPEM, model.Location{Type: model.LocFile, Path: "c.pem"}, "fs", "x509")
}

// I1: certificateProperties.serialNumber is a CycloneDX 1.7 field.
// I2: nistQuantumSecurityLevel must not be 0 for safe algorithms without a category.
func TestI1I2_CBOMIsValid16(t *testing.T) {
	pol, _ := policy.Load("")
	assets := append(certAssets(t, time.Now().AddDate(1, 0, 0)),
		model.Asset{Kind: model.KindAlgorithm, Name: "MACs hmac-sha2-256", Algorithm: "hmac-sha2-256", Usage: model.UsageMAC,
			Confidence: model.ConfidenceMedium, Source: "fs", Locations: []model.Location{{Type: model.LocFile, Path: "sshd_config"}}})
	var buf bytes.Buffer
	meta := cbom.Meta{Classify: func(a model.Asset) (string, string, int) { c := pol.Classify(a); return c.Status, c.NIST, c.Category }}
	if err := cbom.Encode(&buf, assets, meta); err != nil {
		t.Fatal(err)
	}
	var doc struct {
		Components []struct {
			CryptoProperties struct {
				CertificateProperties map[string]any `json:"certificateProperties"`
				AlgorithmProperties   map[string]any `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	for _, c := range doc.Components {
		if _, ok := c.CryptoProperties.CertificateProperties["serialNumber"]; ok {
			t.Error("I1: certificateProperties.serialNumber is not valid in CycloneDX 1.6")
		}
		if lvl, ok := c.CryptoProperties.AlgorithmProperties["nistQuantumSecurityLevel"]; ok && lvl == float64(0) {
			t.Error("I2: quantum-safe algorithm without a category was given nistQuantumSecurityLevel 0")
		}
	}
	dec, err := cbom.Decode(bytes.NewReader(buf.Bytes()))
	if err != nil || dec[0].Cert == nil || dec[0].Cert.Serial == "" {
		t.Errorf("I1: certificate serial not preserved through round trip: %v", err)
	}
}

// I3: a TLS 1.2 server offering only static-RSA suites must be scanned, not skipped.
func TestI3_StaticRSAServerIsScanned(t *testing.T) {
	c := testutil.GenCert(t, "rsa2048", "localhost", time.Now().AddDate(1, 0, 0))
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{c.TLS}, MaxVersion: tls.VersionTLS12,
		CipherSuites: []uint16{tls.TLS_RSA_WITH_AES_128_CBC_SHA},
	})
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func() { conn.(*tls.Conn).Handshake(); conn.Close() }()
		}
	}()
	assets, err := tlsprobe.Probe(context.Background(), ln.Addr().String())
	if err != nil {
		t.Fatalf("static-RSA server not scanned: %v", err)
	}
	found := false
	for _, a := range assets {
		if a.Algorithm == "RSA-KEX" {
			found = true
		}
	}
	if !found {
		t.Error("RSA key transport not reported")
	}
}

// I4: invalid credentials must fail the Kubernetes scan, not exit 0.
func TestI4_UnauthorizedFailsK8sScan(t *testing.T) {
	kube := kubefake.NewSimpleClientset()
	kube.PrependReactor("list", "*", func(clienttesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewUnauthorized("token expired")
	})
	dyn := dynfake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		{Group: "cert-manager.io", Version: "v1", Resource: "certificates"}:       "CertificateList",
		{Group: "gateway.networking.k8s.io", Version: "v1", Resource: "gateways"}: "GatewayList",
		{Group: "apiregistration.k8s.io", Version: "v1", Resource: "apiservices"}: "APIServiceList",
		{Group: "cert-manager.io", Version: "v1", Resource: "issuers"}:            "IssuerList",
		{Group: "cert-manager.io", Version: "v1", Resource: "clusterissuers"}:     "ClusterIssuerList",
	})
	_, _, failed := scanner.Run(context.Background(), []scanner.Scanner{k8sscan.NewWithClients(kube, dyn, "", "")})
	if !failed {
		t.Fatal("unauthorized cluster access must fail the scan")
	}
}

// I5: evaluate must reject non-CBOM input and must not silently pass foreign
// certificates and keys whose algorithm is given by reference.
func TestI5_ForeignRefsAndNonCBOM(t *testing.T) {
	if _, err := cbom.Decode(strings.NewReader(`{}`)); err == nil {
		t.Error("empty JSON accepted as a CBOM")
	}
	if _, err := cbom.Decode(strings.NewReader(`{"bomFormat":"SPDX"}`)); err == nil {
		t.Error("non-CycloneDX document accepted")
	}
	doc := `{"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":[
	 {"type":"cryptographic-asset","bom-ref":"alg-rsa","name":"RSA-512","cryptoProperties":{"assetType":"algorithm","algorithmProperties":{"primitive":"signature"}}},
	 {"type":"cryptographic-asset","bom-ref":"alg-sig","name":"sha1WithRSAEncryption","cryptoProperties":{"assetType":"algorithm"}},
	 {"type":"cryptographic-asset","bom-ref":"key1","name":"key1","cryptoProperties":{"assetType":"related-crypto-material","relatedCryptoMaterialProperties":{"type":"private-key","algorithmRef":"alg-rsa","size":512}}},
	 {"type":"cryptographic-asset","bom-ref":"cert1","name":"cert1","cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"CN=a","issuerName":"CN=b","notValidAfter":"2040-01-01T00:00:00Z","subjectPublicKeyRef":"key1","signatureAlgorithmRef":"alg-sig"}}},
	 {"type":"cryptographic-asset","bom-ref":"cert2","name":"cert2","cryptoProperties":{"assetType":"certificate","certificateProperties":{"subjectName":"CN=c"}}}
	]}`
	assets, err := cbom.Decode(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	pol, _ := policy.Load("")
	got := map[string][]string{}
	for _, f := range pol.Evaluate(assets) {
		got[f.Asset.Name] = append(got[f.Asset.Name], f.RuleID)
	}
	want := map[string]string{"key1": "CLS-003", "cert1": "CLS-002", "cert2": "INF-002"}
	for name, rule := range want {
		if !strings.Contains(strings.Join(got[name], ","), rule) {
			t.Errorf("%s: findings %v, want %s", name, got[name], rule)
		}
	}
}

// I6: composite and JOSE algorithm names must be classified by their worst component.
func TestI6_CompositeNames(t *testing.T) {
	pol, _ := policy.Load("")
	cases := map[string]string{
		"md5WithRSAEncryption":    policy.StatusBroken,
		"sha256WithRSAEncryption": policy.StatusVulnerable,
		"DES-CBC3-SHA":            policy.StatusBroken,
		"RC4-128":                 policy.StatusBroken,
		"ffdhe1024":               policy.StatusBroken,
		"SLH-DSA-SHA2-128s":       policy.StatusSafe,
		"ML-DSA-65-ipd":           policy.StatusSafe,
		"RS256":                   policy.StatusVulnerable,
		"ES384":                   policy.StatusVulnerable,
		"HS256":                   policy.StatusSafe,
		"Frobnicate-9000":         policy.StatusUnknown,
	}
	for name, want := range cases {
		if got := pol.Classify(model.Asset{Algorithm: name}).Status; got != want {
			t.Errorf("%s: %s, want %s", name, got, want)
		}
	}
}

// I7: overlays merge into existing entries field by field.
func TestI7_OverlayMergesFields(t *testing.T) {
	dir := t.TempDir()
	path := writeFile(t, dir, "o.yaml", "rules:\n  - {id: PQC-004, severity: high}\nalgorithms:\n  - {name: RSA, min_bits: 3072}\n")
	pol, err := policy.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	r, _ := pol.Rule("PQC-004")
	if r.Severity != model.High || r.Title == "" || len(r.Match.Kind) == 0 {
		t.Errorf("rule not merged: %+v", r)
	}
	if c := pol.Classify(model.Asset{Algorithm: "rsa-sha2-512"}); c.Status != policy.StatusVulnerable {
		t.Errorf("RSA aliases lost by overlay: %+v", c)
	}
	if c := pol.Classify(model.Asset{Algorithm: "RSA", KeySize: 2048}); c.Status != policy.StatusBroken {
		t.Errorf("min_bits override not applied: %+v", c)
	}
	bad := writeFile(t, dir, "bad.yaml", "rules:\n  - {id: NEW-1, title: t, severity: high, rationale: r, references: [IR8547], remediation: {default: d}}\n")
	if _, err := policy.Load(bad); err == nil {
		t.Error("a rule with no match conditions must be rejected")
	}
}

// I8: HAProxy bind-line TLS options are audited.
func TestI8_HAProxyBindLine(t *testing.T) {
	conf := "frontend web\n  bind :443 ssl crt /etc/ssl/site.pem curves X25519 ciphers RC4-SHA ssl-min-ver TLSv1.0\n"
	got := map[string]bool{}
	for _, a := range detect.ParseConfig([]byte(conf), model.Location{Type: model.LocFile, Path: "/etc/haproxy/haproxy.cfg"}, "fs") {
		got[a.Algorithm+"|"+a.Prop("pq_hybrid")] = true
	}
	for _, want := range []string{"RC4|", "X25519|", "TLSv1.0|", "TLS|false"} {
		if !got[want] {
			t.Errorf("missing %s in %v", want, got)
		}
	}
}
