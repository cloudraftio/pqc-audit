// Package detect turns raw artefacts (certificates, keys, configuration
// files) into model assets. It never retains or returns private key bytes.
package detect

import (
	"crypto/dsa"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"fmt"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

// keyInfo describes a public key without holding it.
type keyInfo struct {
	Algorithm string
	Bits      int
	Curve     string
	Usage     model.Usage
	ID        string // SHA-256 of the PKIX encoding, when it can be computed
}

// describePublic reports the algorithm and size of a public key.
func describePublic(pub any) keyInfo {
	var ki keyInfo
	switch k := pub.(type) {
	case *rsa.PublicKey:
		ki = keyInfo{Algorithm: "RSA", Bits: k.N.BitLen()}
	case *ecdsa.PublicKey:
		ki = keyInfo{Algorithm: "ECDSA", Bits: k.Curve.Params().BitSize, Curve: k.Curve.Params().Name, Usage: model.UsageSignature}
	case ed25519.PublicKey:
		ki = keyInfo{Algorithm: "Ed25519", Bits: 256, Usage: model.UsageSignature}
	case *ed25519.PublicKey:
		return describePublic(*k)
	case *dsa.PublicKey:
		ki = keyInfo{Algorithm: "DSA", Bits: k.P.BitLen(), Usage: model.UsageSignature}
	case *ecdh.PublicKey:
		ki = keyInfo{Algorithm: "X25519", Bits: 256, Usage: model.UsageKeyExchange}
		if fmt.Sprint(k.Curve()) != "X25519" {
			ki = keyInfo{Algorithm: "ECDH", Curve: fmt.Sprint(k.Curve()), Usage: model.UsageKeyExchange}
		}
	default:
		return keyInfo{}
	}
	if der, err := x509.MarshalPKIXPublicKey(pub); err == nil {
		sum := sha256.Sum256(der)
		ki.ID = hex.EncodeToString(sum[:])
	}
	return ki
}

// describePrivate reports on a parsed private key via its public half.
func describePrivate(priv any) keyInfo {
	switch k := priv.(type) {
	case *rsa.PrivateKey:
		return describePublic(&k.PublicKey)
	case *ecdsa.PrivateKey:
		return describePublic(&k.PublicKey)
	case ed25519.PrivateKey:
		return describePublic(k.Public())
	case *ed25519.PrivateKey:
		return describePublic(k.Public())
	case *dsa.PrivateKey:
		return describePublic(&k.PublicKey)
	case *ecdh.PrivateKey:
		return describePublic(k.PublicKey())
	}
	return keyInfo{}
}

// Object identifiers for keys Go's x509 package may not parse.
var oidNames = map[string]string{
	"2.16.840.1.101.3.4.4.1":  "ML-KEM-512",
	"2.16.840.1.101.3.4.4.2":  "ML-KEM-768",
	"2.16.840.1.101.3.4.4.3":  "ML-KEM-1024",
	"2.16.840.1.101.3.4.3.17": "ML-DSA-44",
	"2.16.840.1.101.3.4.3.18": "ML-DSA-65",
	"2.16.840.1.101.3.4.3.19": "ML-DSA-87",
	"1.2.840.113549.1.1.1":    "RSA",
	"1.2.840.10045.2.1":       "EC",
	"1.2.840.10040.4.1":       "DSA",
	"1.3.101.110":             "X25519",
	"1.3.101.111":             "X448",
	"1.3.101.112":             "Ed25519",
	"1.3.101.113":             "Ed448",
}

func oidName(oid asn1.ObjectIdentifier) string {
	s := oid.String()
	if n, ok := oidNames[s]; ok {
		return n
	}
	// SLH-DSA parameter sets: 2.16.840.1.101.3.4.3.20 - .31
	if len(oid) == 9 && s[:len("2.16.840.1.101.3.4.3.")] == "2.16.840.1.101.3.4.3." && oid[8] >= 20 && oid[8] <= 31 {
		return "SLH-DSA"
	}
	return "OID " + s
}

// algorithmFromPKCS8 reads only the algorithm identifier of a PKCS#8 blob.
func algorithmFromPKCS8(der []byte) (string, bool) {
	var p struct {
		Version int
		Algo    pkix.AlgorithmIdentifier
		Key     []byte
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil || len(p.Algo.Algorithm) == 0 {
		return "", false
	}
	return oidName(p.Algo.Algorithm), true
}

// algorithmFromSPKI reads only the algorithm identifier of a public key.
func algorithmFromSPKI(der []byte) (string, bool) {
	var p struct {
		Algo pkix.AlgorithmIdentifier
		Key  asn1.BitString
	}
	if _, err := asn1.Unmarshal(der, &p); err != nil || len(p.Algo.Algorithm) == 0 {
		return "", false
	}
	return oidName(p.Algo.Algorithm), true
}

func keyAsset(ki keyInfo, private bool, loc model.Location, source, context string) model.Asset {
	usage := ki.Usage
	if usage == "" {
		usage = model.UsageUnknown
	}
	label := ki.Algorithm
	if ki.Curve != "" {
		label += " " + ki.Curve
	} else if ki.Bits > 0 && ki.Algorithm != "Ed25519" && ki.Algorithm != "X25519" {
		label = fmt.Sprintf("%s-%d", ki.Algorithm, ki.Bits)
	}
	a := model.Asset{
		Kind: model.KindKey, Algorithm: ki.Algorithm, KeySize: ki.Bits, Curve: ki.Curve,
		Usage: usage, Confidence: model.ConfidenceHigh, Source: source, Context: context,
		Locations: []model.Location{loc}, Props: map[string]string{},
	}
	if private {
		a.Name = label + " private key"
		a.Props["private"] = "true"
		if ki.ID != "" {
			a.Identity = "priv:" + ki.ID
		}
	} else {
		a.Name = label + " public key"
		if ki.ID != "" {
			a.Identity = "pub:" + ki.ID
		}
	}
	return a
}
