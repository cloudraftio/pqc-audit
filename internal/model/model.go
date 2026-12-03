// Package model defines the data types shared by scanners, the policy
// evaluator, the CBOM codec and the reporters.
package model

import (
	"fmt"
	"strings"
	"time"
)

// Severity ranks a finding.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = []string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "unknown"
	}
	return severityNames[s]
}

// ParseSeverity converts a name such as "high" to a Severity.
func ParseSeverity(v string) (Severity, error) {
	for i, n := range severityNames {
		if strings.EqualFold(strings.TrimSpace(v), n) {
			return Severity(i), nil
		}
	}
	return Info, fmt.Errorf("unknown severity %q (want one of %s)", v, strings.Join(severityNames, ", "))
}

func (s Severity) MarshalText() ([]byte, error) { return []byte(s.String()), nil }

func (s *Severity) UnmarshalText(b []byte) error {
	v, err := ParseSeverity(string(b))
	if err != nil {
		return err
	}
	*s = v
	return nil
}

// Kind is the type of cryptographic asset.
type Kind string

const (
	KindAlgorithm   Kind = "algorithm"
	KindCertificate Kind = "certificate"
	KindKey         Kind = "key"
	KindProtocol    Kind = "protocol"
	KindLibrary     Kind = "library"
	KindKeystore    Kind = "keystore"
)

// Usage says what the cryptography is used for, when the scanner can tell.
type Usage string

const (
	UsageKeyExchange Usage = "key-exchange"
	UsageSignature   Usage = "signature"
	UsageEncryption  Usage = "encryption"
	UsageHash        Usage = "hash"
	UsageMAC         Usage = "mac"
	UsageKDF         Usage = "kdf"
	UsageUnknown     Usage = "unknown"
)

// Confidence says how sure the scanner is that the asset is really in use.
type Confidence string

const (
	ConfidenceHigh   Confidence = "high"   // parsed artefact or live handshake
	ConfidenceMedium Confidence = "medium" // configuration directive
	ConfidenceLow    Confidence = "low"    // source text pattern
)

// Location types.
const (
	LocFile     = "file"
	LocEndpoint = "endpoint"
	LocK8s      = "k8s"
)

// Location is where an asset was observed.
type Location struct {
	Type   string `json:"type"`
	Path   string `json:"path"`
	Line   int    `json:"line,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func (l Location) String() string {
	s := l.Path
	if l.Line > 0 {
		s = fmt.Sprintf("%s:%d", s, l.Line)
	}
	if l.Detail != "" {
		s += " (" + l.Detail + ")"
	}
	return s
}

// CertInfo holds the certificate fields the audit needs.
type CertInfo struct {
	Subject            string    `json:"subject"`
	Issuer             string    `json:"issuer"`
	Serial             string    `json:"serial,omitempty"`
	NotBefore          time.Time `json:"notBefore"`
	NotAfter           time.Time `json:"notAfter"`
	SignatureAlgorithm string    `json:"signatureAlgorithm"`
	IsCA               bool      `json:"isCA,omitempty"`
	SelfSigned         bool      `json:"selfSigned,omitempty"`
}

// LibraryInfo describes a cryptographic library dependency.
type LibraryInfo struct {
	Name      string `json:"name"`
	Version   string `json:"version,omitempty"`
	Ecosystem string `json:"ecosystem,omitempty"`
}

// Asset is one observed use of cryptography.
type Asset struct {
	Kind       Kind       `json:"kind"`
	Name       string     `json:"name"`
	Algorithm  string     `json:"algorithm,omitempty"`
	KeySize    int        `json:"keySize,omitempty"`
	Curve      string     `json:"curve,omitempty"`
	Usage      Usage      `json:"usage,omitempty"`
	Confidence Confidence `json:"confidence"`
	// Source is the scanner that produced the asset.
	Source string `json:"source"`
	// Context is the technology the asset was found in (nginx, sshd, go,
	// x509, tls, cert-manager ...). It selects remediation text.
	Context string `json:"context,omitempty"`
	// Identity is a stable identifier (certificate or public key
	// fingerprint) used for deduplication when present.
	Identity  string            `json:"identity,omitempty"`
	Cert      *CertInfo         `json:"certificate,omitempty"`
	Library   *LibraryInfo      `json:"library,omitempty"`
	Props     map[string]string `json:"properties,omitempty"`
	Locations []Location        `json:"locations"`
}

// Prop returns a property value or "".
func (a Asset) Prop(k string) string { return a.Props[k] }

// Finding is one policy rule matched on one asset.
type Finding struct {
	RuleID      string   `json:"ruleId"`
	Title       string   `json:"title"`
	Severity    Severity `json:"severity"`
	Status      string   `json:"quantumStatus"`
	NIST        string   `json:"nistStatus,omitempty"`
	Rationale   string   `json:"rationale"`
	Remediation string   `json:"remediation"`
	References  []string `json:"references"`
	Asset       Asset    `json:"asset"`
}

// Gap records something the scan could not look at.
type Gap struct {
	Target  string `json:"target"`
	Message string `json:"message"`
}
