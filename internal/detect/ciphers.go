package detect

import (
	"regexp"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

// CipherPart is one algorithm implied by a cipher suite name.
type CipherPart struct {
	Algorithm string
	Usage     model.Usage
}

var (
	aesRe  = regexp.MustCompile(`AES[_-]?(128|192|256)(?:[_-](GCM|CCM|CBC))?`)
	desRe  = regexp.MustCompile(`(^|[^3A-Z])DES([^A-Z]|$)`)
	kxPref = []string{"ECDHE", "DHE", "EDH", "ADH", "AECDH", "ECDH", "DH", "PSK", "SRP", "TLS_", "TLS13", "KRB5", "GOST"}
)

// CipherSuiteAlgorithms breaks a TLS cipher suite name (IANA or OpenSSL
// style) or an OpenSSL cipher-string keyword into the algorithms worth
// auditing: the bulk cipher, known-weak components, and static RSA key
// transport. Ephemeral key exchange is audited through group lists instead.
func CipherSuiteAlgorithms(name string) []CipherPart {
	u := strings.ToUpper(strings.TrimSpace(name))
	if u == "" {
		return nil
	}
	var out []CipherPart
	add := func(alg string, usage model.Usage) { out = append(out, CipherPart{alg, usage}) }

	switch u {
	case "KRSA", "RSA":
		add("RSA-KEX", model.UsageKeyExchange)
		return out
	case "LOW":
		add("DES", model.UsageEncryption)
		return out
	case "EXP", "EXPORT", "EXPORT40", "EXPORT56":
		add("EXPORT", model.UsageEncryption)
		return out
	case "ENULL", "ANULL", "NULL":
		add("NULL", model.UsageEncryption)
		return out
	}

	switch {
	case strings.Contains(u, "RC4"):
		add("RC4", model.UsageEncryption)
	case strings.Contains(u, "3DES") || strings.Contains(u, "DES-CBC3") || strings.Contains(u, "DES_EDE"):
		add("3DES", model.UsageEncryption)
	case desRe.MatchString(u):
		add("DES", model.UsageEncryption)
	case strings.Contains(u, "IDEA"):
		add("IDEA", model.UsageEncryption)
	case strings.Contains(u, "RC2"):
		add("RC2", model.UsageEncryption)
	case strings.Contains(u, "NULL"):
		add("NULL", model.UsageEncryption)
	case strings.Contains(u, "CHACHA20"):
		add("ChaCha20-Poly1305", model.UsageEncryption)
	case strings.Contains(u, "CAMELLIA"):
		add("Camellia", model.UsageEncryption)
	case strings.Contains(u, "ARIA"):
		add("ARIA", model.UsageEncryption)
	default:
		if m := aesRe.FindStringSubmatch(u); m != nil {
			mode := m[2]
			if mode == "" {
				mode = "CBC"
			}
			add("AES-"+m[1]+"-"+mode, model.UsageEncryption)
		}
	}
	if strings.HasPrefix(u, "EXP-") || strings.Contains(u, "EXPORT") {
		add("EXPORT", model.UsageEncryption)
	}
	if strings.Contains(u, "MD5") {
		add("MD5", model.UsageMAC)
	}
	if len(out) == 0 {
		return nil // a keyword such as HIGH or ECDHE, not a suite
	}
	// Static RSA key transport.
	if strings.HasPrefix(u, "TLS_RSA_WITH_") || strings.HasPrefix(u, "SSL_RSA_WITH_") {
		add("RSA-KEX", model.UsageKeyExchange)
	} else if strings.Contains(u, "-") {
		static := true
		for _, p := range kxPref {
			if strings.HasPrefix(u, p) {
				static = false
			}
		}
		if static {
			add("RSA-KEX", model.UsageKeyExchange)
		}
	}
	return out
}
