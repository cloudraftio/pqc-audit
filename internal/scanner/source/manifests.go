package source

import (
	"encoding/json"
	"regexp"
	"strconv"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

func isManifest(base string) bool {
	switch base {
	case "go.mod", "package.json", "requirements.txt", "pyproject.toml", "pom.xml", "build.gradle", "build.gradle.kts", "Cargo.toml":
		return true
	}
	return false
}

// pqc is "true", "false" or "" (not known).
type libRule struct {
	pqc string
}

var goLibs = map[string]libRule{
	"golang.org/x/crypto":                    {},
	"github.com/cloudflare/circl":            {pqc: "true"},
	"github.com/open-quantum-safe/liboqs-go": {pqc: "true"},
	"filippo.io/mlkem768":                    {pqc: "true"},
	"filippo.io/age":                         {},
	"filippo.io/edwards25519":                {},
	"github.com/ProtonMail/go-crypto":        {},
	"github.com/golang-jwt/jwt":              {},
	"github.com/dgrijalva/jwt-go":            {},
	"github.com/go-jose/go-jose":             {},
	"github.com/square/go-jose":              {},
	"github.com/lestrrat-go/jwx":             {},
	"github.com/tink-crypto/tink-go":         {},
	"github.com/google/tink/go":              {},
	"github.com/refraction-networking/utls":  {},
	"github.com/quic-go/quic-go":             {},
	"github.com/pion/dtls":                   {},
	"github.com/miekg/pkcs11":                {},
	"github.com/btcsuite/btcd/btcec":         {},
	"github.com/ethereum/go-ethereum":        {},
}

var npmLibs = map[string]libRule{
	"node-forge": {pqc: "false"}, "crypto-js": {pqc: "false"}, "jsrsasign": {pqc: "false"},
	"elliptic": {pqc: "false"}, "tweetnacl": {pqc: "false"}, "node-rsa": {pqc: "false"},
	"bcryptjs": {}, "jsonwebtoken": {}, "jose": {}, "sjcl": {pqc: "false"},
	"@noble/curves": {}, "@noble/hashes": {}, "@noble/post-quantum": {pqc: "true"},
	"mlkem": {pqc: "true"}, "crystals-kyber-js": {pqc: "true"}, "@openpgp/web-stream-tools": {}, "openpgp": {},
	"libsodium-wrappers": {pqc: "false"},
}

var pyLibs = map[string]libRule{
	"cryptography": {}, "pycryptodome": {}, "pycryptodomex": {}, "pycrypto": {pqc: "false"},
	"pyopenssl": {}, "rsa": {pqc: "false"}, "ecdsa": {pqc: "false"}, "paramiko": {},
	"pynacl": {pqc: "false"}, "pyjwt": {}, "python-jose": {}, "m2crypto": {},
	"liboqs-python": {pqc: "true"}, "oqs": {pqc: "true"}, "pqcrypto": {pqc: "true"}, "kyber-py": {pqc: "true"}, "dilithium-py": {pqc: "true"},
}

var cargoLibs = map[string]libRule{
	"ring": {pqc: "false"}, "rsa": {pqc: "false"}, "openssl": {}, "rustls": {}, "aws-lc-rs": {pqc: "true"},
	"ml-kem": {pqc: "true"}, "ml-dsa": {pqc: "true"}, "slh-dsa": {pqc: "true"}, "pqcrypto": {pqc: "true"}, "oqs": {pqc: "true"},
	"ed25519-dalek": {pqc: "false"}, "x25519-dalek": {pqc: "false"}, "p256": {pqc: "false"}, "p384": {pqc: "false"},
	"k256": {pqc: "false"}, "sha1": {}, "md-5": {}, "des": {}, "native-tls": {}, "sodiumoxide": {pqc: "false"},
}

// versionAtLeast compares dotted numeric versions; unparseable parts are 0.
func versionAtLeast(v, min string) bool {
	parse := func(s string) []int {
		s = strings.TrimLeft(s, "v^~=>< ")
		var out []int
		for _, p := range strings.FieldsFunc(s, func(r rune) bool { return r == '.' || r == '-' || r == '+' }) {
			n, err := strconv.Atoi(p)
			if err != nil {
				break
			}
			out = append(out, n)
		}
		return out
	}
	a, b := parse(v), parse(min)
	for i := 0; i < len(b); i++ {
		x := 0
		if i < len(a) {
			x = a[i]
		}
		if x != b[i] {
			return x > b[i]
		}
	}
	return true
}

func library(name, version, ecosystem, pqc string, loc model.Location) model.Asset {
	label := name
	if version != "" {
		label += " " + version
	}
	a := model.Asset{
		Kind: model.KindLibrary, Name: label, Confidence: model.ConfidenceHigh,
		Source: sourceName, Context: ecosystem,
		Library:   &model.LibraryInfo{Name: name, Version: version, Ecosystem: ecosystem},
		Props:     map[string]string{},
		Locations: []model.Location{loc},
	}
	if pqc != "" {
		a.Props["pqc_capable"] = pqc
	}
	return a
}

var (
	goDirective = regexp.MustCompile(`^go\s+(\d+\.\d+(?:\.\d+)?)`)
	goRequire   = regexp.MustCompile(`^(?:require\s+)?([\w./~-]+\.[\w./~-]+)\s+(v[\w.+-]+)`)
	pyReq       = regexp.MustCompile(`^\s*["']?([A-Za-z0-9_.-]+)\s*(?:\[[^\]]*\])?\s*(?:[=~<>!]=?\s*([0-9][\w.]*))?`)
	bcMaven     = regexp.MustCompile(`<artifactId>\s*(bc(?:prov|pkix|fips|tls|pqc|util)[\w-]*)\s*</artifactId>\s*<version>\s*([\d.]+)\s*</version>`)
	bcGradle    = regexp.MustCompile(`org\.bouncycastle:(bc(?:prov|pkix|fips|tls|pqc|util)[\w-]*):([\d.]+)`)
	cargoDep    = regexp.MustCompile(`^([A-Za-z0-9_-]+)\s*=\s*(?:"([^"]+)"|\{[^}]*version\s*=\s*"([^"]+)")?`)
)

func lineOf(data []byte, offset int) int {
	return 1 + strings.Count(string(data[:offset]), "\n")
}

func parseManifest(base string, data []byte, loc model.Location) []model.Asset {
	var out []model.Asset
	at := func(line int) model.Location { l := loc; l.Line = line; return l }
	lines := strings.Split(string(data), "\n")

	switch base {
	case "go.mod":
		for i, raw := range lines {
			l := strings.TrimSpace(raw)
			if m := goDirective.FindStringSubmatch(l); m != nil {
				out = append(out, library("Go toolchain", m[1], "go", strconv.FormatBool(versionAtLeast(m[1], "1.24")), at(i+1)))
				continue
			}
			if m := goRequire.FindStringSubmatch(l); m != nil {
				for prefix, rule := range goLibs {
					if m[1] == prefix || strings.HasPrefix(m[1], prefix+"/") {
						out = append(out, library(m[1], m[2], "go", rule.pqc, at(i+1)))
						break
					}
				}
			}
		}
	case "package.json":
		var pkg struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(data, &pkg) != nil {
			return nil
		}
		for _, deps := range []map[string]string{pkg.Dependencies, pkg.DevDependencies} {
			for name, ver := range deps {
				if rule, ok := npmLibs[name]; ok {
					line := 0
					if i := strings.Index(string(data), `"`+name+`"`); i >= 0 {
						line = lineOf(data, i)
					}
					out = append(out, library(name, ver, "javascript", rule.pqc, at(line)))
				}
			}
		}
	case "requirements.txt", "pyproject.toml":
		for i, raw := range lines {
			l := strings.TrimSpace(raw)
			if l == "" || strings.HasPrefix(l, "#") || strings.HasPrefix(l, "-") || strings.HasPrefix(l, "[") {
				continue
			}
			if base == "pyproject.toml" {
				// Dependencies appear as quoted strings or `name = "ver"` keys.
				l = strings.TrimRight(strings.TrimSpace(l), ",")
				if k, v, ok := strings.Cut(l, "="); ok && !strings.HasPrefix(l, `"`) && !strings.HasPrefix(l, `'`) {
					l = strings.TrimSpace(k) + "==" + strings.Trim(strings.TrimSpace(v), `"'^~>=< `)
				}
			}
			m := pyReq.FindStringSubmatch(l)
			if m == nil {
				continue
			}
			name := strings.ToLower(strings.ReplaceAll(m[1], "_", "-"))
			if rule, ok := pyLibs[name]; ok {
				out = append(out, library(name, m[2], "python", rule.pqc, at(i+1)))
			}
		}
	case "pom.xml":
		for _, m := range bcMaven.FindAllSubmatchIndex(data, -1) {
			name, ver := string(data[m[2]:m[3]]), string(data[m[4]:m[5]])
			out = append(out, library("Bouncy Castle "+name, ver, "java", strconv.FormatBool(versionAtLeast(ver, "1.79")), at(lineOf(data, m[0]))))
		}
	case "build.gradle", "build.gradle.kts":
		for _, m := range bcGradle.FindAllSubmatchIndex(data, -1) {
			name, ver := string(data[m[2]:m[3]]), string(data[m[4]:m[5]])
			out = append(out, library("Bouncy Castle "+name, ver, "java", strconv.FormatBool(versionAtLeast(ver, "1.79")), at(lineOf(data, m[0]))))
		}
	case "Cargo.toml":
		for i, raw := range lines {
			m := cargoDep.FindStringSubmatch(strings.TrimSpace(raw))
			if m == nil {
				continue
			}
			if rule, ok := cargoLibs[m[1]]; ok {
				ver := m[2]
				if ver == "" {
					ver = m[3]
				}
				out = append(out, library(m[1], ver, "rust", rule.pqc, at(i+1)))
			}
		}
	}
	return out
}
