package detect

import (
	"bufio"
	"bytes"
	"path/filepath"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

// IsConfigCandidate reports whether a path is worth passing to ParseConfig.
func IsConfigCandidate(path string) bool {
	base := strings.ToLower(filepath.Base(path))
	switch filepath.Ext(base) {
	case ".conf", ".cfg", ".cnf", ".config":
		return true
	}
	switch base {
	case "sshd_config", "ssh_config", "nginx.conf", "httpd.conf", "apache2.conf", "haproxy.cfg", "openssl.cnf":
		return true
	}
	return isSSHConfig(path) || isCryptoPolicy(path)
}

func isSSHConfig(path string) bool {
	p := filepath.ToSlash(strings.ToLower(path))
	base := filepath.Base(p)
	if base == "sshd_config" || base == "ssh_config" {
		return true
	}
	if strings.Contains(p, "/sshd_config.d/") || strings.Contains(p, "/ssh_config.d/") {
		return true
	}
	return base == "config" && strings.HasSuffix(filepath.Dir(p), ".ssh")
}

func isCryptoPolicy(path string) bool {
	p := filepath.ToSlash(strings.ToLower(path))
	return strings.Contains(p, "crypto-policies") && filepath.Base(p) == "config"
}

func sshContext(path string) string {
	p := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(p, "sshd_config") {
		return "sshd"
	}
	return "ssh"
}

type cfgParser struct {
	loc    model.Location
	source string
	out    []model.Asset
}

func (c *cfgParser) emit(line int, kind model.Kind, name, alg string, usage model.Usage, context string, props map[string]string) {
	l := c.loc
	l.Line = line
	c.out = append(c.out, model.Asset{
		Kind: kind, Name: name, Algorithm: alg, Usage: usage,
		Confidence: model.ConfidenceMedium, Source: c.source, Context: context,
		Props: props, Locations: []model.Location{l},
	})
}

func splitList(v string, seps string) []string {
	return strings.FieldsFunc(v, func(r rune) bool { return strings.ContainsRune(seps, r) })
}

func isHybridName(n string) bool {
	l := strings.ToLower(n)
	return strings.Contains(l, "mlkem") || strings.Contains(l, "kyber") || strings.Contains(l, "sntrup")
}

// groups handles a TLS named-group / curve list.
func (c *cfgParser) groups(line int, directive, value, context string) {
	hybrid, n := false, 0
	for _, g := range splitList(value, ":, \t") {
		g = strings.Trim(g, "?*/")
		if g == "" || strings.EqualFold(g, "auto") {
			continue
		}
		n++
		if isHybridName(g) {
			hybrid = true
		}
		c.emit(line, model.KindAlgorithm, directive+" "+g, g, model.UsageKeyExchange, context, nil)
	}
	if n > 0 {
		c.emit(line, model.KindProtocol, "TLS key exchange groups ("+directive+")", "TLS", model.UsageKeyExchange, context,
			map[string]string{"pq_hybrid": boolStr(hybrid), "groups": value})
	}
}

func boolStr(b bool) string {
	if b {
		return "true"
	}
	return "false"
}

// ciphers handles an OpenSSL cipher string.
// cipherKeywords maps OpenSSL exclusion keywords to the algorithms they remove.
var cipherKeywords = map[string]string{
	"3DES": "3DES", "DES": "DES", "RC4": "RC4", "RC2": "RC2", "IDEA": "IDEA", "MD5": "MD5",
	"ANULL": "NULL", "ENULL": "NULL", "NULL": "NULL", "EXP": "EXPORT", "EXPORT": "EXPORT",
	"KRSA": "RSA-KEX", "RSA": "RSA-KEX", "CAMELLIA": "Camellia", "ARIA": "ARIA", "CHACHA20": "ChaCha20-Poly1305",
}

func (c *cfgParser) ciphers(line int, directive, value, context string) {
	// Exclusions (!X, -X) apply to the whole list. OpenSSL lets a later +X
	// re-add something removed with -X; that rare case is not modelled.
	removed := map[string]bool{}
	for _, tok := range splitList(value, ":, \t") {
		if tok == "" || (tok[0] != '!' && tok[0] != '-') {
			continue
		}
		name := strings.ToUpper(tok[1:])
		if alg, ok := cipherKeywords[name]; ok {
			removed[alg] = true
		}
		for _, cp := range CipherSuiteAlgorithms(name) {
			removed[cp.Algorithm] = true
		}
	}
	seen := map[string]bool{}
	for _, tok := range splitList(value, ":, \t") {
		if tok == "" || tok[0] == '!' || tok[0] == '-' {
			continue
		}
		tok = strings.TrimPrefix(tok, "+")
		tok = strings.SplitN(tok, "@", 2)[0]
		for _, part := range strings.Split(tok, "+") {
			for _, cp := range CipherSuiteAlgorithms(part) {
				key := cp.Algorithm
				if seen[key] || removed[key] {
					continue
				}
				seen[key] = true
				c.emit(line, model.KindAlgorithm, directive+" "+part, cp.Algorithm, cp.Usage, context, nil)
			}
		}
	}
}

// protocols handles a list of enabled TLS versions.
func (c *cfgParser) protocols(line int, directive string, enabled []string, context string) {
	has13 := false
	for _, v := range enabled {
		if strings.EqualFold(v, "TLSv1.3") {
			has13 = true
		}
		c.emit(line, model.KindProtocol, directive+" "+v, v, "", context, nil)
	}
	if len(enabled) > 0 && !has13 {
		c.emit(line, model.KindProtocol, "TLS 1.3 not enabled ("+directive+")", "TLS", model.UsageKeyExchange, context,
			map[string]string{"pq_hybrid": "false", "reason": "post-quantum key exchange requires TLS 1.3"})
	}
}

func apacheProtocols(value string) []string {
	all := []string{"TLSv1", "TLSv1.1", "TLSv1.2", "TLSv1.3"}
	set := map[string]bool{}
	for _, tok := range strings.Fields(value) {
		switch {
		case strings.EqualFold(tok, "all") || strings.EqualFold(tok, "+all"):
			for _, v := range all {
				set[v] = true
			}
		case strings.HasPrefix(tok, "-"):
			for k := range set {
				if strings.EqualFold(k, tok[1:]) {
					delete(set, k)
				}
			}
		default:
			set[strings.TrimPrefix(tok, "+")] = true
		}
	}
	var out []string
	for _, v := range append(all, "SSLv2", "SSLv3") {
		for k := range set {
			if strings.EqualFold(k, v) {
				out = append(out, v)
			}
		}
	}
	return out
}

var sshDirectives = map[string]model.Usage{
	"kexalgorithms":            model.UsageKeyExchange,
	"ciphers":                  model.UsageEncryption,
	"macs":                     model.UsageMAC,
	"hostkeyalgorithms":        model.UsageSignature,
	"pubkeyacceptedalgorithms": model.UsageSignature,
	"pubkeyacceptedkeytypes":   model.UsageSignature,
	"casignaturealgorithms":    model.UsageSignature,
}

func (c *cfgParser) ssh(line int, key, value, context string) {
	usage, ok := sshDirectives[strings.ToLower(key)]
	if !ok || value == "" {
		return
	}
	if value[0] == '-' {
		return // removes algorithms from the default set
	}
	explicit := value[0] != '+' && value[0] != '^'
	value = strings.TrimLeft(value, "+^")
	hybrid, n := false, 0
	for _, alg := range splitList(value, ", \t") {
		if strings.ContainsAny(alg, "*?") {
			continue
		}
		n++
		if isHybridName(alg) {
			hybrid = true
		}
		name := alg
		if strings.EqualFold(alg, "none") {
			alg = "NULL" // HPN-SSH "Ciphers none" / "MACs none"
		}
		c.emit(line, model.KindAlgorithm, key+" "+name, alg, usage, context, nil)
	}
	if usage == model.UsageKeyExchange && explicit && n > 0 {
		c.emit(line, model.KindProtocol, "SSH key exchange configuration", "SSH", model.UsageKeyExchange, context,
			map[string]string{"pq_hybrid": boolStr(hybrid), "kex": value})
	}
}

// ParseConfig extracts cryptographic settings from sshd/ssh, nginx, Apache,
// HAProxy and OpenSSL configuration files and RHEL-style crypto policies.
// It reads directives line by line; anything it does not recognise is
// ignored.
func ParseConfig(data []byte, loc model.Location, source string) []model.Asset {
	c := &cfgParser{loc: loc, source: source}
	path := loc.Path
	isSSH := isSSHConfig(path)
	isCnf := strings.EqualFold(filepath.Ext(path), ".cnf") && isOpenSSLConfig(path, data)

	if isCryptoPolicy(path) {
		for i, raw := range strings.Split(string(data), "\n") {
			v := strings.ToUpper(strings.TrimSpace(raw))
			if v == "" || strings.HasPrefix(v, "#") {
				continue
			}
			parts := strings.Split(v, ":")
			switch {
			case parts[0] == "LEGACY":
				c.emit(i+1, model.KindAlgorithm, "system crypto policy LEGACY (permits SHA-1 signatures)", "SHA-1", model.UsageSignature, "crypto-policies", nil)
			default:
				for _, sub := range parts[1:] {
					if sub == "SHA1" {
						c.emit(i+1, model.KindAlgorithm, "system crypto policy submodule SHA1 (permits SHA-1 signatures)", "SHA-1", model.UsageSignature, "crypto-policies", nil)
					}
				}
			}
		}
		return c.out
	}

	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if i := strings.IndexByte(text, '#'); i >= 0 {
			text = strings.TrimSpace(text[:i])
		}
		if text == "" {
			continue
		}

		if isCnf {
			k, v, ok := strings.Cut(text, "=")
			if !ok {
				continue
			}
			k, v = strings.ToLower(strings.TrimSpace(k)), strings.TrimSpace(v)
			switch k {
			case "minprotocol":
				switch strings.ToLower(v) {
				case "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1":
					c.emit(line, model.KindProtocol, "MinProtocol "+v, v, "", "openssl", nil)
				}
			case "cipherstring", "ciphersuites":
				c.ciphers(line, "CipherString", v, "openssl")
			case "groups", "curves":
				c.groups(line, "Groups", v, "openssl")
			}
			continue
		}

		fields := strings.Fields(text)
		key := strings.TrimSuffix(fields[0], "=")
		value := strings.TrimSpace(text[len(fields[0]):])
		value = strings.TrimPrefix(value, "=")
		value = strings.TrimSpace(value)

		if isSSH {
			c.ssh(line, key, value, sshContext(path))
			continue
		}

		nv := strings.Trim(strings.TrimSuffix(value, ";"), `"' `)
		if (key == "bind" || key == "server") && hasToken(fields, "ssl") {
			c.haproxyLine(line, key, fields[1:])
			continue
		}
		switch key {
		// nginx
		case "ssl_protocols":
			c.protocols(line, key, strings.Fields(nv), "nginx")
		case "ssl_ciphers":
			c.ciphers(line, key, nv, "nginx")
		case "ssl_ecdh_curve":
			c.groups(line, key, nv, "nginx")
		// haproxy
		case "ssl-default-bind-ciphers", "ssl-default-server-ciphers", "ssl-default-bind-ciphersuites", "ssl-default-server-ciphersuites":
			c.ciphers(line, key, nv, "haproxy")
		case "ssl-default-bind-curves", "ssl-default-server-curves":
			c.groups(line, key, nv, "haproxy")
		case "ssl-default-bind-options", "ssl-default-server-options":
			toks := strings.Fields(nv)
			for i, t := range toks {
				lt := strings.ToLower(t)
				var ver string
				if lt == "ssl-min-ver" && i+1 < len(toks) {
					ver = toks[i+1]
				} else if strings.HasPrefix(lt, "force-") {
					ver = map[string]string{"force-sslv3": "SSLv3", "force-tlsv10": "TLSv1.0", "force-tlsv11": "TLSv1.1"}[lt]
				}
				switch strings.ToLower(ver) {
				case "sslv3", "tlsv1.0", "tlsv1.1":
					c.emit(line, model.KindProtocol, key+" "+ver, ver, "", "haproxy", nil)
				}
			}
		default:
			// Apache directives are case-insensitive.
			switch strings.ToLower(key) {
			case "sslprotocol", "sslproxyprotocol":
				c.protocols(line, key, apacheProtocols(nv), "apache")
			case "sslciphersuite", "sslproxyciphersuite":
				v := nv
				if f := strings.Fields(nv); len(f) == 2 && (strings.EqualFold(f[0], "SSL") || strings.EqualFold(f[0], "TLSv1.3")) {
					v = f[1]
				}
				c.ciphers(line, key, v, "apache")
			case "sslopensslconfcmd":
				f := strings.Fields(nv)
				if len(f) >= 2 {
					switch strings.ToLower(f[0]) {
					case "groups", "curves":
						c.groups(line, key+" "+f[0], strings.Join(f[1:], ""), "apache")
					case "minprotocol":
						switch strings.ToLower(f[1]) {
						case "sslv3", "tlsv1", "tlsv1.0", "tlsv1.1":
							c.emit(line, model.KindProtocol, key+" MinProtocol "+f[1], f[1], "", "apache", nil)
						}
					}
				}
			}
		}
	}
	return c.out
}

func hasToken(fields []string, tok string) bool {
	for _, f := range fields {
		if f == tok {
			return true
		}
	}
	return false
}

// haproxyLine reads TLS options given inline on an HAProxy bind or server
// line, which override the ssl-default-* globals.
func (c *cfgParser) haproxyLine(line int, key string, toks []string) {
	legacy := map[string]string{"force-sslv3": "SSLv3", "force-tlsv10": "TLSv1.0", "force-tlsv11": "TLSv1.1"}
	for i, t := range toks {
		next := ""
		if i+1 < len(toks) {
			next = toks[i+1]
		}
		switch strings.ToLower(t) {
		case "ciphers", "ciphersuites":
			c.ciphers(line, key+" "+t, next, "haproxy")
		case "curves":
			c.groups(line, key+" curves", next, "haproxy")
		case "ssl-min-ver":
			switch strings.ToLower(next) {
			case "sslv3", "tlsv1.0", "tlsv1.1":
				c.emit(line, model.KindProtocol, key+" ssl-min-ver "+next, next, "", "haproxy", nil)
			}
		default:
			if v, ok := legacy[strings.ToLower(t)]; ok {
				c.emit(line, model.KindProtocol, key+" "+t, v, "", "haproxy", nil)
			}
		}
	}
}

// isOpenSSLConfig tells an OpenSSL configuration file apart from other
// *.cnf files (MySQL's my.cnf, for example) by name or content.
func isOpenSSLConfig(path string, data []byte) bool {
	p := strings.ToLower(filepath.ToSlash(path))
	if strings.Contains(filepath.Base(p), "openssl") {
		return true
	}
	lower := strings.ToLower(string(data))
	for _, marker := range []string{"openssl_conf", "system_default", "ssl_conf", "cipherstring", "minprotocol", "[ req ]", "[req]", "[ ca ]", "[ca]"} {
		if strings.Contains(lower, marker) {
			return true
		}
	}
	return false
}
