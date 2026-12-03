package cbom

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/detect"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

func sample(t *testing.T) []model.Asset {
	c := testutil.GenCert(t, "rsa2048", "web.test", time.Date(2037, 1, 1, 0, 0, 0, 0, time.UTC))
	fileLoc := model.Location{Type: model.LocFile, Path: "/etc/ssl/web.pem"}
	inv := model.NewInventory()
	for _, a := range detect.ParsePEM(append(c.CertPEM, c.KeyPEM...), fileLoc, "fs", "x509") {
		inv.Add(a)
	}
	inv.Add(detect.CertAsset(c.X509, model.Location{Type: model.LocEndpoint, Path: "web.test:443", Detail: "chain[0]"}, "tls", "x509"))
	for _, a := range detect.ParseConfig([]byte("KexAlgorithms curve25519-sha256\nCiphers 3des-cbc\n"), model.Location{Type: model.LocFile, Path: "/etc/ssh/sshd_config"}, "fs") {
		inv.Add(a)
	}
	inv.Add(model.Asset{Kind: model.KindProtocol, Name: "TLS endpoint web.test:443", Algorithm: "TLS", Usage: model.UsageKeyExchange,
		Confidence: model.ConfidenceHigh, Source: "tls", Context: "tls", Identity: "tls:web.test:443",
		Props:     map[string]string{"pq_hybrid": "false", "version": "TLSv1.2", "cipher_suite": "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"},
		Locations: []model.Location{{Type: model.LocEndpoint, Path: "web.test:443"}}})
	inv.Add(model.Asset{Kind: model.KindLibrary, Name: "Go toolchain 1.21", Confidence: model.ConfidenceHigh, Source: "source", Context: "go",
		Library: &model.LibraryInfo{Name: "Go toolchain", Version: "1.21", Ecosystem: "go"}, Props: map[string]string{"pqc_capable": "false"},
		Locations: []model.Location{{Type: model.LocFile, Path: "go.mod", Line: 3}}})
	inv.Add(model.Asset{Kind: model.KindKeystore, Name: "keystore a.jks", Confidence: model.ConfidenceHigh, Source: "fs", Context: "keystore",
		Locations: []model.Location{{Type: model.LocFile, Path: "a.jks"}}})
	inv.Add(model.Asset{Kind: model.KindAlgorithm, Name: "MD5 in go source", Algorithm: "MD5", Usage: model.UsageHash, Confidence: model.ConfidenceLow,
		Source: "source", Context: "go", Locations: []model.Location{{Type: model.LocFile, Path: "a.go", Line: 7, Detail: "md5.Sum(x)"}}})
	inv.Add(model.Asset{Kind: model.KindKey, Name: "cert-manager Certificate requesting RSA-2048", Algorithm: "RSA", KeySize: 2048, Usage: model.UsageSignature,
		Confidence: model.ConfidenceMedium, Source: "k8s", Context: "cert-manager",
		Locations: []model.Location{{Type: model.LocK8s, Path: "Certificate/shop/web"}}})
	return inv.Assets()
}

func TestRoundTripKeepsFindings(t *testing.T) {
	pol, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	assets := sample(t)
	var buf bytes.Buffer
	meta := Meta{ToolVersion: "test", Targets: []string{"fs:/etc"}, Timestamp: time.Unix(0, 0),
		Classify: func(a model.Asset) (string, string, int) {
			c := pol.Classify(a)
			return c.Status, c.NIST, c.Category
		}}
	if err := Encode(&buf, assets, meta); err != nil {
		t.Fatal(err)
	}

	var doc map[string]any
	if err := json.Unmarshal(buf.Bytes(), &doc); err != nil {
		t.Fatal(err)
	}
	if doc["bomFormat"] != "CycloneDX" || doc["specVersion"] != "1.6" {
		t.Errorf("bomFormat/specVersion = %v/%v", doc["bomFormat"], doc["specVersion"])
	}
	out := buf.String()
	for _, want := range []string{`"cryptographic-asset"`, `"cryptoProperties"`, `"certificateProperties"`, `"relatedCryptoMaterialProperties"`,
		`"protocolProperties"`, `"algorithmProperties"`, `"pqcaudit:quantumStatus"`, `"quantum-vulnerable"`, `"occurrences"`} {
		if !strings.Contains(out, want) {
			t.Errorf("CBOM lacks %s", want)
		}
	}
	if strings.Contains(out, "PRIVATE KEY") {
		t.Error("CBOM contains key material")
	}

	decoded, err := Decode(bytes.NewReader(buf.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if len(decoded) != len(assets) {
		t.Fatalf("decoded %d assets, want %d", len(decoded), len(assets))
	}
	want, _ := json.MarshalIndent(pol.Evaluate(assets), "", " ")
	got, _ := json.MarshalIndent(pol.Evaluate(decoded), "", " ")
	if !bytes.Equal(want, got) {
		wl, gl := strings.Split(string(want), "\n"), strings.Split(string(got), "\n")
		for i := 0; i < len(wl) && i < len(gl); i++ {
			if wl[i] != gl[i] {
				t.Fatalf("findings differ after round trip at line %d:\n before: %s\n after:  %s", i, wl[i], gl[i])
			}
		}
		t.Fatalf("findings differ in length: %d vs %d lines", len(wl), len(gl))
	}

	var again bytes.Buffer
	if err := Encode(&again, decoded, meta); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), again.Bytes()) {
		t.Error("encoding is not stable across a round trip")
	}
}

const foreign = `{
  "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
  "components": [
    {"type": "library", "name": "left-pad", "version": "1.0.0"},
    {"type": "cryptographic-asset", "name": "RSA-2048", "bom-ref": "a1",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "pke"}},
     "evidence": {"occurrences": [{"location": "src/Main.java", "line": 12}]}},
    {"type": "cryptographic-asset", "name": "SHA256", "bom-ref": "a2",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "hash"}}},
    {"type": "cryptographic-asset", "name": "Frobnicate-9000", "bom-ref": "a3",
     "cryptoProperties": {"assetType": "algorithm", "algorithmProperties": {"primitive": "other"}}},
    {"type": "cryptographic-asset", "name": "TLS", "bom-ref": "a4",
     "cryptoProperties": {"assetType": "protocol", "protocolProperties": {"type": "tls", "version": "1.0"}}}
  ]
}`

func TestForeignCBOM(t *testing.T) {
	pol, _ := policy.Load("")
	assets, err := Decode(strings.NewReader(foreign))
	if err != nil {
		t.Fatal(err)
	}
	if len(assets) != 4 {
		t.Fatalf("want 4 crypto assets, got %d", len(assets))
	}
	got := map[string]string{}
	for _, f := range pol.Evaluate(assets) {
		got[f.Asset.Name] = f.RuleID + "/" + f.Severity.String()
	}
	want := map[string]string{"RSA-2048": "PQC-002/high", "Frobnicate-9000": "INF-002/info", "TLS": "CLS-001/critical"}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: got %q, want %q", k, got[k], v)
		}
	}
	if _, ok := got["SHA256"]; ok {
		t.Errorf("SHA-256 should produce no finding, got %s", got["SHA256"])
	}
	if assets[0].Locations[0].Path != "src/Main.java" || assets[0].Locations[0].Line != 12 {
		t.Errorf("occurrence not mapped: %+v", assets[0].Locations)
	}
	if _, err := Decode(strings.NewReader("not json")); err == nil {
		t.Error("garbage input should be an error")
	}
}
