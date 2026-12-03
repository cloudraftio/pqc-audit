package detect

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/testutil"
)

var fileLoc = model.Location{Type: model.LocFile, Path: "/x/file"}

func TestParsePEMCertsAndKeys(t *testing.T) {
	cases := []struct {
		alg, want string
		bits      int
	}{{"rsa2048", "RSA", 2048}, {"rsa1024", "RSA", 1024}, {"ecdsa", "ECDSA", 256}, {"ed25519", "Ed25519", 256}}
	for _, tc := range cases {
		c := testutil.GenCert(t, tc.alg, "example.test", time.Now().AddDate(1, 0, 0))
		bundle := append([]byte("# comment line\n"), c.CertPEM...)
		bundle = append(bundle, c.KeyPEM...)
		got := ParsePEM(bundle, fileLoc, "fs", "x509")
		if len(got) != 2 {
			t.Fatalf("%s: want 2 assets, got %d", tc.alg, len(got))
		}
		cert, key := got[0], got[1]
		if cert.Kind != model.KindCertificate || cert.Algorithm != tc.want || cert.KeySize != tc.bits {
			t.Errorf("%s cert: %+v", tc.alg, cert)
		}
		if cert.Cert == nil || !cert.Cert.SelfSigned || cert.Identity == "" || cert.Locations[0].Line != 2 {
			t.Errorf("%s cert metadata: %+v loc %+v", tc.alg, cert.Cert, cert.Locations)
		}
		if tc.alg != "ed25519" && cert.Props["sig_hash"] != "SHA-256" {
			t.Errorf("%s sig_hash = %q", tc.alg, cert.Props["sig_hash"])
		}
		if key.Kind != model.KindKey || key.Algorithm != tc.want || key.KeySize != tc.bits || key.Props["private"] != "true" {
			t.Errorf("%s key: %+v", tc.alg, key)
		}
		// No key material may appear in an asset.
		js, _ := json.Marshal(got)
		block, _ := pem.Decode(c.KeyPEM)
		if strings.Contains(string(js), string(c.KeyPEM)) || strings.Contains(string(js), "PRIVATE KEY-----") || len(block.Bytes) == 0 {
			t.Errorf("%s: key material leaked into asset JSON", tc.alg)
		}
	}
}

func TestParsePEMGarbage(t *testing.T) {
	c := testutil.GenCert(t, "ecdsa", "x", time.Now().AddDate(1, 0, 0))
	inputs := [][]byte{
		[]byte("docs say: paste -----BEGIN CERTIFICATE----- here"),
		c.CertPEM[:len(c.CertPEM)/2],
		[]byte("-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n"),
		[]byte("-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"),
		[]byte("-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----\n"),
		nil,
	}
	for i, in := range inputs {
		got := ParsePEM(in, fileLoc, "fs", "x509")
		for _, a := range got {
			if a.Kind == model.KindCertificate {
				t.Errorf("input %d produced a certificate", i)
			}
		}
	}
	if _, ok := ParseDERCert([]byte{0x30, 0x82, 0x01, 0x00, 0xff}, fileLoc, "fs", "x509"); ok {
		t.Error("garbage DER parsed")
	}
	if _, ok := ParseDERCert(c.DER, fileLoc, "fs", "x509"); !ok {
		t.Error("valid DER not parsed")
	}
}

func TestEncryptedAndPQKeys(t *testing.T) {
	enc := []byte("-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n")
	got := ParsePEM(enc, fileLoc, "fs", "x509")
	if len(got) != 1 || got[0].Props["encrypted"] != "true" || got[0].Algorithm != "" {
		t.Errorf("encrypted key: %+v", got)
	}
	legacy := []byte("-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-128-CBC,00\n\nAAAA\n-----END RSA PRIVATE KEY-----\n")
	got = ParsePEM(legacy, fileLoc, "fs", "x509")
	if len(got) != 1 || got[0].Algorithm != "RSA" {
		t.Errorf("legacy encrypted RSA key: %+v", got)
	}
}

func TestAuthorizedKeysAndOpenSSH(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	data := append([]byte("# c\nnot a key\n"), ssh.MarshalAuthorizedKey(sshPub)...)
	got := ParseAuthorizedKeys(data, fileLoc, "fs")
	if len(got) != 1 || got[0].Algorithm != "Ed25519" || got[0].Locations[0].Line != 3 {
		t.Fatalf("authorized_keys: %+v", got)
	}
	block, err := ssh.MarshalPrivateKey(priv, "")
	if err != nil {
		t.Fatal(err)
	}
	got = ParsePEM(pem.EncodeToMemory(block), fileLoc, "fs", "sshd")
	if len(got) != 1 || got[0].Algorithm != "Ed25519" || got[0].Props["private"] != "true" {
		t.Fatalf("openssh private: %+v", got)
	}
	encBlock, err := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	if err != nil {
		t.Fatal(err)
	}
	got = ParsePEM(pem.EncodeToMemory(encBlock), fileLoc, "fs", "sshd")
	if len(got) != 1 || got[0].Kind != model.KindKey {
		t.Fatalf("encrypted openssh private: %+v", got)
	}
}

func algs(as []model.Asset) map[string]model.Asset {
	m := map[string]model.Asset{}
	for _, a := range as {
		m[a.Algorithm+"|"+string(a.Kind)] = a
	}
	return m
}

func TestParseConfigSSHD(t *testing.T) {
	loc := model.Location{Type: model.LocFile, Path: "/etc/ssh/sshd_config"}
	conf := "# sshd\nKexAlgorithms curve25519-sha256,diffie-hellman-group1-sha1\nCiphers aes256-ctr,3des-cbc\nMACs hmac-sha2-256,hmac-md5\nHostKeyAlgorithms ssh-rsa,ssh-ed25519\n"
	m := algs(ParseConfig([]byte(conf), loc, "fs"))
	for _, want := range []string{"curve25519-sha256|algorithm", "diffie-hellman-group1-sha1|algorithm", "3des-cbc|algorithm", "hmac-md5|algorithm", "ssh-rsa|algorithm", "SSH|protocol"} {
		if _, ok := m[want]; !ok {
			t.Errorf("missing %s in %v", want, keys(m))
		}
	}
	if p := m["SSH|protocol"]; p.Props["pq_hybrid"] != "false" || p.Context != "sshd" || p.Locations[0].Line != 2 {
		t.Errorf("ssh protocol asset: %+v", p)
	}
	if m["3des-cbc|algorithm"].Usage != model.UsageEncryption || m["hmac-md5|algorithm"].Usage != model.UsageMAC {
		t.Error("wrong usage")
	}

	m = algs(ParseConfig([]byte("KexAlgorithms mlkem768x25519-sha256,curve25519-sha256\n"), loc, "fs"))
	if m["SSH|protocol"].Props["pq_hybrid"] != "true" {
		t.Error("hybrid kex not detected")
	}
	m = algs(ParseConfig([]byte("KexAlgorithms +diffie-hellman-group1-sha1\nCiphers -3des-cbc\n"), loc, "fs"))
	if _, ok := m["SSH|protocol"]; ok {
		t.Error("additive KexAlgorithms must not decide pq_hybrid")
	}
	if _, ok := m["diffie-hellman-group1-sha1|algorithm"]; !ok {
		t.Error("added kex not reported")
	}
	if _, ok := m["3des-cbc|algorithm"]; ok {
		t.Error("removed cipher reported")
	}
}

func keys(m map[string]model.Asset) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestParseConfigWebServers(t *testing.T) {
	nginx := "server {\n  ssl_protocols TLSv1 TLSv1.2;\n  ssl_ciphers 'ECDHE-RSA-AES128-GCM-SHA256:AES256-SHA:RC4-SHA:!aNULL';\n  ssl_ecdh_curve X25519:prime256v1;\n}\n"
	m := algs(ParseConfig([]byte(nginx), model.Location{Type: model.LocFile, Path: "/etc/nginx/nginx.conf"}, "fs"))
	for _, want := range []string{"TLSv1|protocol", "TLSv1.2|protocol", "TLS|protocol", "RC4|algorithm", "RSA-KEX|algorithm", "AES-128-GCM|algorithm", "X25519|algorithm", "prime256v1|algorithm"} {
		if _, ok := m[want]; !ok {
			t.Errorf("nginx: missing %s in %v", want, keys(m))
		}
	}
	if _, ok := m["NULL|algorithm"]; ok {
		t.Error("nginx: excluded !aNULL reported")
	}
	if m["RC4|algorithm"].Context != "nginx" || m["RC4|algorithm"].Locations[0].Line != 3 {
		t.Errorf("nginx: bad context/line %+v", m["RC4|algorithm"])
	}

	m = algs(ParseConfig([]byte("ssl_protocols TLSv1.2 TLSv1.3;\nssl_ecdh_curve X25519MLKEM768:X25519;\n"), model.Location{Path: "/etc/nginx/conf.d/a.conf"}, "fs"))
	if m["TLS|protocol"].Props["pq_hybrid"] != "true" {
		t.Errorf("nginx hybrid group: %+v", m["TLS|protocol"])
	}

	apache := "SSLProtocol all -SSLv3 -TLSv1\nSSLCipherSuite HIGH:!aNULL:DES-CBC3-SHA\nSSLOpenSSLConfCmd Groups X25519:secp384r1\n"
	m = algs(ParseConfig([]byte(apache), model.Location{Path: "/etc/httpd/conf.d/ssl.conf"}, "fs"))
	for _, want := range []string{"TLSv1.1|protocol", "3DES|algorithm", "secp384r1|algorithm"} {
		if _, ok := m[want]; !ok {
			t.Errorf("apache: missing %s in %v", want, keys(m))
		}
	}
	if _, ok := m["TLSv1|protocol"]; ok {
		t.Error("apache: -TLSv1 still reported")
	}

	haproxy := "global\n  ssl-default-bind-options ssl-min-ver TLSv1.0\n  ssl-default-bind-curves X25519:P-256\n  ssl-default-bind-ciphers ECDHE+AESGCM:RC4-MD5\n"
	m = algs(ParseConfig([]byte(haproxy), model.Location{Path: "/etc/haproxy/haproxy.cfg"}, "fs"))
	for _, want := range []string{"TLSv1.0|protocol", "P-256|algorithm", "RC4|algorithm", "MD5|algorithm"} {
		if _, ok := m[want]; !ok {
			t.Errorf("haproxy: missing %s in %v", want, keys(m))
		}
	}

	cnf := "[system_default_sect]\nMinProtocol = TLSv1\nCipherString = DEFAULT@SECLEVEL=1\nGroups = X25519:P-256\n"
	m = algs(ParseConfig([]byte(cnf), model.Location{Path: "/etc/ssl/openssl.cnf"}, "fs"))
	if _, ok := m["TLSv1|protocol"]; !ok {
		t.Errorf("openssl: %v", keys(m))
	}
	if m["TLS|protocol"].Props["pq_hybrid"] != "false" || m["TLS|protocol"].Context != "openssl" {
		t.Errorf("openssl groups: %+v", m["TLS|protocol"])
	}

	m = algs(ParseConfig([]byte("LEGACY\n"), model.Location{Path: "/etc/crypto-policies/config"}, "fs"))
	if _, ok := m["SHA-1|algorithm"]; !ok {
		t.Error("crypto-policies LEGACY not flagged")
	}
}

func TestCipherSuiteAlgorithms(t *testing.T) {
	cases := map[string][]string{
		"TLS_RSA_WITH_AES_128_CBC_SHA":          {"AES-128-CBC", "RSA-KEX"},
		"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384": {"AES-256-GCM"},
		"TLS_AES_128_GCM_SHA256":                {"AES-128-GCM"},
		"TLS_CHACHA20_POLY1305_SHA256":          {"ChaCha20-Poly1305"},
		"ECDHE-RSA-DES-CBC3-SHA":                {"3DES"},
		"DES-CBC-SHA":                           {"DES", "RSA-KEX"},
		"EXP-RC4-MD5":                           {"RC4", "EXPORT", "MD5", "RSA-KEX"},
		"HIGH":                                  nil,
		"ECDHE":                                 nil,
		"kRSA":                                  {"RSA-KEX"},
	}
	for in, want := range cases {
		var got []string
		for _, p := range CipherSuiteAlgorithms(in) {
			got = append(got, p.Algorithm)
		}
		if strings.Join(got, ",") != strings.Join(want, ",") {
			t.Errorf("%s: got %v, want %v", in, got, want)
		}
	}
}
