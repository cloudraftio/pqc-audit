package source

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
)

func write(t *testing.T, root, rel, data string) {
	t.Helper()
	p := filepath.Join(root, rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
}

func scan(t *testing.T, root string) []model.Asset {
	t.Helper()
	inv, gaps, failed := scanner.Run(context.Background(), []scanner.Scanner{New(root, nil)})
	if failed || len(gaps) > 0 {
		t.Fatalf("scan failed: %v", gaps)
	}
	return inv.Assets()
}

func TestRulesAreValid(t *testing.T) {
	rules, err := LoadRules()
	if err != nil {
		t.Fatal(err)
	}
	pol, err := policy.Load("")
	if err != nil {
		t.Fatal(err)
	}
	langs := map[string]bool{}
	for _, l := range languageByExt {
		langs[l] = true
	}
	ids := map[string]bool{}
	for _, r := range rules {
		if ids[r.ID] {
			t.Errorf("duplicate rule id %s", r.ID)
		}
		ids[r.ID] = true
		if _, ok := pol.Lookup(r.Algorithm); !ok {
			t.Errorf("%s: algorithm %q is not in the policy catalog", r.ID, r.Algorithm)
		}
		for _, l := range r.Languages {
			if !langs[l] {
				t.Errorf("%s: unknown language %s", r.ID, l)
			}
		}
	}
}

func TestLanguages(t *testing.T) {
	cases := []struct {
		file, code, alg, context string
		usage                    model.Usage
	}{
		{"a.go", "package a\n\nvar h = md5.Sum(nil)\n", "MD5", "go", model.UsageHash},
		{"b.go", "package a\n\nk, _ := rsa.GenerateKey(rand.Reader, 2048)\n", "RSA", "go", model.UsageSignature},
		{"c.py", "import hashlib\n\nh = hashlib.sha1(b'x')\n", "SHA-1", "python", model.UsageHash},
		{"D.java", "class D {\n\n  KeyPairGenerator g = KeyPairGenerator.getInstance(\"RSA\");\n}\n", "RSA", "java", model.UsageUnknown},
		{"e.ts", "import c from 'crypto'\n\nconst e = c.createECDH('prime256v1')\n", "ECDH", "javascript", model.UsageKeyExchange},
		{"f.c", "#include <openssl/evp.h>\n\nconst EVP_MD *m = EVP_md5();\n", "MD5", "c", model.UsageHash},
		{"g.rs", "use x25519_dalek::EphemeralSecret;\n\nlet s = 1;\n", "X25519", "rust", model.UsageKeyExchange},
		{"h.cs", "class H {\n\n  var r = RSA.Create(2048);\n}\n", "RSA", "csharp", model.UsageUnknown},
	}
	for _, tc := range cases {
		root := t.TempDir()
		write(t, root, tc.file, tc.code)
		got := scan(t, root)
		if len(got) != 1 {
			t.Errorf("%s: want 1 asset, got %+v", tc.file, got)
			continue
		}
		a := got[0]
		if a.Algorithm != tc.alg || a.Context != tc.context || a.Usage != tc.usage || a.Confidence != model.ConfidenceLow {
			t.Errorf("%s: got %s/%s/%s/%s", tc.file, a.Algorithm, a.Context, a.Usage, a.Confidence)
		}
		wantLine := 3
		if tc.file == "g.rs" {
			wantLine = 1
		}
		if a.Locations[0].Line != wantLine {
			t.Errorf("%s: line %d, want %d", tc.file, a.Locations[0].Line, wantLine)
		}
	}
}

func TestCommentsAndSkippedDirs(t *testing.T) {
	root := t.TempDir()
	write(t, root, "a.go", "package a\n// md5.Sum(nil) is bad\n/* sha1.New() */\n")
	write(t, root, "a.py", "# hashlib.md5(x)\n")
	write(t, root, "vendor/x/x.go", "package x\nvar h = md5.Sum(nil)\n")
	write(t, root, "node_modules/x/x.js", "createHash('md5')\n")
	write(t, root, "notes.txt", "md5.Sum(nil)\n")
	if got := scan(t, root); len(got) != 0 {
		t.Errorf("want nothing, got %+v", got)
	}
}

func TestManifests(t *testing.T) {
	root := t.TempDir()
	write(t, root, "old/go.mod", "module x\n\ngo 1.21\n\nrequire golang.org/x/crypto v0.20.0\n")
	write(t, root, "new/go.mod", "module y\n\ngo 1.24.1\n\nrequire (\n\tgithub.com/cloudflare/circl v1.5.0\n)\n")
	write(t, root, "java/pom.xml", "<dependency><groupId>org.bouncycastle</groupId>\n<artifactId>bcprov-jdk18on</artifactId>\n<version>1.70</version></dependency>\n")
	write(t, root, "java2/build.gradle", "implementation 'org.bouncycastle:bcprov-jdk18on:1.80'\n")
	write(t, root, "js/package.json", `{"dependencies": {"node-forge": "^1.3.1", "left-pad": "1.0.0"}}`)
	write(t, root, "py/requirements.txt", "# deps\nrequests==2.0\npycrypto==2.6.1\ncryptography>=42.0\n")
	write(t, root, "rs/Cargo.toml", "[package]\nname = \"x\"\n\n[dependencies]\nring = \"0.17\"\nml-kem = { version = \"0.2\" }\n")

	got := map[string]string{}
	for _, a := range scan(t, root) {
		if a.Kind != model.KindLibrary {
			t.Errorf("unexpected asset %+v", a)
			continue
		}
		v, ok := a.Props["pqc_capable"]
		if !ok {
			v = "unset"
		}
		got[a.Name] = v
	}
	want := map[string]string{
		"Go toolchain 1.21": "false", "Go toolchain 1.24.1": "true",
		"golang.org/x/crypto v0.20.0": "unset", "github.com/cloudflare/circl v1.5.0": "true",
		"Bouncy Castle bcprov-jdk18on 1.70": "false", "Bouncy Castle bcprov-jdk18on 1.80": "true",
		"node-forge ^1.3.1": "false", "pycrypto 2.6.1": "false", "cryptography 42.0": "unset",
		"ring 0.17": "false", "ml-kem 0.2": "true",
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("%s: pqc_capable=%q, want %q", k, got[k], v)
		}
	}
	if len(got) != len(want) {
		t.Errorf("got %d libraries, want %d: %v", len(got), len(want), got)
	}
}

func TestVersionAtLeast(t *testing.T) {
	for _, tc := range []struct {
		v, min string
		want   bool
	}{{"1.24", "1.24", true}, {"1.23.9", "1.24", false}, {"1.100", "1.79", true}, {"v3.5.0", "3.5", true}, {"3.4.1", "3.5", false}, {"1.79-beta", "1.79", true}} {
		if got := versionAtLeast(tc.v, tc.min); got != tc.want {
			t.Errorf("versionAtLeast(%s,%s)=%v", tc.v, tc.min, got)
		}
	}
}
