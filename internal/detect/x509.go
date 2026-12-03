package detect

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"strings"

	"golang.org/x/crypto/ssh"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

func sigHash(alg string) string {
	u := strings.ToUpper(alg)
	switch {
	case strings.Contains(u, "MD2"):
		return "MD2"
	case strings.Contains(u, "MD5"):
		return "MD5"
	case strings.Contains(u, "SHA1"):
		return "SHA-1"
	case strings.Contains(u, "SHA256"):
		return "SHA-256"
	case strings.Contains(u, "SHA384"):
		return "SHA-384"
	case strings.Contains(u, "SHA512"):
		return "SHA-512"
	}
	return ""
}

// CertAsset describes a parsed certificate.
func CertAsset(c *x509.Certificate, loc model.Location, source, context string) model.Asset {
	ki := describePublic(c.PublicKey)
	if ki.Algorithm == "" {
		if n, ok := algorithmFromSPKI(c.RawSubjectPublicKeyInfo); ok {
			ki.Algorithm = n
		} else {
			ki.Algorithm = c.PublicKeyAlgorithm.String()
		}
	}
	sum := sha256.Sum256(c.Raw)
	subject := c.Subject.String()
	name := c.Subject.CommonName
	if name == "" {
		name = subject
	}
	if name == "" && len(c.DNSNames) > 0 {
		name = c.DNSNames[0]
	}
	a := model.Asset{
		Kind: model.KindCertificate, Name: "certificate " + name,
		Algorithm: ki.Algorithm, KeySize: ki.Bits, Curve: ki.Curve,
		Usage: model.UsageSignature, Confidence: model.ConfidenceHigh,
		Source: source, Context: context,
		Identity: hex.EncodeToString(sum[:]),
		Cert: &model.CertInfo{
			Subject: subject, Issuer: c.Issuer.String(), Serial: c.SerialNumber.Text(16),
			NotBefore: c.NotBefore.UTC(), NotAfter: c.NotAfter.UTC(),
			SignatureAlgorithm: c.SignatureAlgorithm.String(),
			IsCA:               c.IsCA,
			SelfSigned:         bytes.Equal(c.RawSubject, c.RawIssuer),
		},
		Props:     map[string]string{},
		Locations: []model.Location{loc},
	}
	if h := sigHash(c.SignatureAlgorithm.String()); h != "" {
		a.Props["sig_hash"] = h
	}
	return a
}

// ParseDERCert tries to read data as a single DER certificate.
func ParseDERCert(data []byte, loc model.Location, source, context string) (model.Asset, bool) {
	if len(data) < 4 || data[0] != 0x30 {
		return model.Asset{}, false
	}
	c, err := x509.ParseCertificate(data)
	if err != nil {
		return model.Asset{}, false
	}
	return CertAsset(c, loc, source, context), true
}

// HasPEM reports whether data may contain PEM blocks.
func HasPEM(data []byte) bool { return bytes.Contains(data, []byte("-----BEGIN ")) }

// ParsePEM returns an asset for every certificate and key found in PEM
// blocks. Blocks that do not parse are skipped. Private keys are reduced to
// their algorithm and size; no key material leaves this function.
func ParsePEM(data []byte, loc model.Location, source, context string) []model.Asset {
	var out []model.Asset
	rest := data
	for {
		start := len(data) - len(rest)
		if i := bytes.Index(rest, []byte("-----BEGIN ")); i >= 0 {
			start += i
		}
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			return out
		}
		l := loc
		if l.Type == model.LocFile && l.Line == 0 {
			l.Line = 1 + bytes.Count(data[:start], []byte("\n"))
		}
		encrypted := block.Headers["DEK-Info"] != "" || strings.Contains(block.Headers["Proc-Type"], "ENCRYPTED")
		switch block.Type {
		case "CERTIFICATE", "TRUSTED CERTIFICATE", "X509 CERTIFICATE":
			if c, err := x509.ParseCertificate(block.Bytes); err == nil {
				out = append(out, CertAsset(c, l, source, context))
			}
		case "PUBLIC KEY":
			if pub, err := x509.ParsePKIXPublicKey(block.Bytes); err == nil {
				if ki := describePublic(pub); ki.Algorithm != "" {
					out = append(out, keyAsset(ki, false, l, source, context))
					continue
				}
			}
			if n, ok := algorithmFromSPKI(block.Bytes); ok {
				out = append(out, keyAsset(keyInfo{Algorithm: n}, false, l, source, context))
			}
		case "RSA PUBLIC KEY":
			if pub, err := x509.ParsePKCS1PublicKey(block.Bytes); err == nil {
				out = append(out, keyAsset(describePublic(pub), false, l, source, context))
			}
		case "RSA PRIVATE KEY":
			if encrypted {
				out = append(out, keyAsset(keyInfo{Algorithm: "RSA"}, true, l, source, context))
			} else if k, err := x509.ParsePKCS1PrivateKey(block.Bytes); err == nil {
				out = append(out, keyAsset(describePrivate(k), true, l, source, context))
			}
		case "EC PRIVATE KEY":
			if encrypted {
				out = append(out, keyAsset(keyInfo{Algorithm: "EC"}, true, l, source, context))
			} else if k, err := x509.ParseECPrivateKey(block.Bytes); err == nil {
				out = append(out, keyAsset(describePrivate(k), true, l, source, context))
			}
		case "DSA PRIVATE KEY":
			if encrypted {
				out = append(out, keyAsset(keyInfo{Algorithm: "DSA", Usage: model.UsageSignature}, true, l, source, context))
			} else if k, err := ssh.ParseRawPrivateKey(pem.EncodeToMemory(block)); err == nil {
				if ki := describePrivate(k); ki.Algorithm != "" {
					out = append(out, keyAsset(ki, true, l, source, context))
				}
			}
		case "PRIVATE KEY":
			if k, err := x509.ParsePKCS8PrivateKey(block.Bytes); err == nil {
				if ki := describePrivate(k); ki.Algorithm != "" {
					out = append(out, keyAsset(ki, true, l, source, context))
					continue
				}
			}
			if n, ok := algorithmFromPKCS8(block.Bytes); ok {
				out = append(out, keyAsset(keyInfo{Algorithm: n}, true, l, source, context))
			}
		case "ENCRYPTED PRIVATE KEY":
			a := keyAsset(keyInfo{}, true, l, source, context)
			a.Name = "encrypted private key"
			a.Props["encrypted"] = "true"
			out = append(out, a)
		case "OPENSSH PRIVATE KEY":
			if a, ok := opensshPrivate(pem.EncodeToMemory(block), l, source, context); ok {
				out = append(out, a)
			}
		}
	}
}

// opensshPrivate describes an OpenSSH private key. Blocks that are neither a
// parseable key nor an encrypted key are not reported.
func opensshPrivate(pemBytes []byte, loc model.Location, source, context string) (model.Asset, bool) {
	k, err := ssh.ParseRawPrivateKey(pemBytes)
	if err == nil {
		ki := describePrivate(k)
		return keyAsset(ki, true, loc, source, context), ki.Algorithm != ""
	}
	var missing *ssh.PassphraseMissingError
	if !errors.As(err, &missing) {
		return model.Asset{}, false
	}
	if missing.PublicKey != nil {
		if ki := sshKeyInfo(missing.PublicKey); ki.Algorithm != "" {
			return keyAsset(ki, true, loc, source, context), true
		}
	}
	a := keyAsset(keyInfo{}, true, loc, source, context)
	a.Name = "encrypted private key"
	a.Props["encrypted"] = "true"
	return a, true
}
