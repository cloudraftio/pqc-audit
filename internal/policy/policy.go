// Package policy holds the algorithm catalog and the rules that turn an
// inventory of cryptographic assets into findings.
package policy

import (
	_ "embed"
	"fmt"
	"os"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

//go:embed data/policy.yaml
var embedded []byte

// Quantum status values.
const (
	StatusBroken     = "broken"
	StatusWeak       = "weak"
	StatusVulnerable = "quantum-vulnerable"
	StatusHybrid     = "hybrid"
	StatusSafe       = "quantum-safe"
	StatusNeutral    = "neutral"
	StatusUnknown    = "unknown"
)

// Algorithm is one catalog entry.
type Algorithm struct {
	Name      string   `yaml:"name"`
	Primitive string   `yaml:"primitive"`
	Status    string   `yaml:"status"`
	NIST      string   `yaml:"nist"`
	Category  int      `yaml:"category"`
	MinBits   int      `yaml:"min_bits"`
	Aliases   []string `yaml:"aliases"`
	Note      string   `yaml:"note"`
}

// Match is the condition part of a rule. Empty fields match anything.
type Match struct {
	Status         []string            `yaml:"status"`
	NIST           []string            `yaml:"nist"`
	Kind           []string            `yaml:"kind"`
	Usage          []string            `yaml:"usage"`
	Algorithm      []string            `yaml:"algorithm"`
	Primitive      []string            `yaml:"primitive"`
	Context        []string            `yaml:"context"`
	Props          map[string][]string `yaml:"props"`
	SelfSigned     *bool               `yaml:"self_signed"`
	CertValidAfter string              `yaml:"cert_valid_after"` // "deprecate" or "disallow"
	Known          *bool               `yaml:"known"`
}

// Remediation is guidance text, optionally specialised by asset context.
type Remediation struct {
	Default  string            `yaml:"default"`
	Contexts map[string]string `yaml:"contexts"`
}

// Rule is one policy rule.
type Rule struct {
	ID          string         `yaml:"id"`
	Class       string         `yaml:"class"`
	Title       string         `yaml:"title"`
	Severity    model.Severity `yaml:"severity"`
	Match       Match          `yaml:"match"`
	Rationale   string         `yaml:"rationale"`
	References  []string       `yaml:"references"`
	Remediation Remediation    `yaml:"remediation"`
}

// Timeline holds the NIST transition years.
type Timeline struct {
	DeprecateAfter int `yaml:"deprecate_after"`
	DisallowAfter  int `yaml:"disallow_after"`
}

type file struct {
	Version    int               `yaml:"version"`
	Profile    string            `yaml:"profile"`
	Verified   string            `yaml:"verified"`
	Timeline   Timeline          `yaml:"timeline"`
	References map[string]string `yaml:"references"`
	Algorithms []Algorithm       `yaml:"algorithms"`
	Rules      []Rule            `yaml:"rules"`
	Disable    []string          `yaml:"disable"`
}

// Policy is a loaded catalog and rule set.
type Policy struct {
	Profile    string
	Verified   string
	Timeline   Timeline
	References map[string]string
	Algorithms []Algorithm
	rules      []Rule
	index      map[string]*Algorithm
}

// Load returns the embedded policy, with the overlay file merged over it
// when overlayPath is not empty.
func Load(overlayPath string) (*Policy, error) {
	var base file
	if err := yaml.Unmarshal(embedded, &base); err != nil {
		return nil, fmt.Errorf("embedded policy: %w", err)
	}
	if overlayPath != "" {
		data, err := os.ReadFile(overlayPath)
		if err != nil {
			return nil, fmt.Errorf("policy overlay: %w", err)
		}
		var ov file
		if err := yaml.Unmarshal(data, &ov); err != nil {
			return nil, fmt.Errorf("policy overlay %s: %w", overlayPath, err)
		}
		merge(&base, ov)
	}
	return build(base)
}

func merge(base *file, ov file) {
	if ov.Profile != "" {
		base.Profile = ov.Profile
	}
	if ov.Verified != "" {
		base.Verified = ov.Verified
	}
	if ov.Timeline.DeprecateAfter != 0 {
		base.Timeline.DeprecateAfter = ov.Timeline.DeprecateAfter
	}
	if ov.Timeline.DisallowAfter != 0 {
		base.Timeline.DisallowAfter = ov.Timeline.DisallowAfter
	}
	for k, v := range ov.References {
		base.References[k] = v
	}
	for _, a := range ov.Algorithms {
		replaced := false
		for i := range base.Algorithms {
			if strings.EqualFold(base.Algorithms[i].Name, a.Name) {
				base.Algorithms[i] = a
				replaced = true
			}
		}
		if !replaced {
			base.Algorithms = append(base.Algorithms, a)
		}
	}
	for _, r := range ov.Rules {
		replaced := false
		for i := range base.Rules {
			if base.Rules[i].ID == r.ID {
				base.Rules[i] = r
				replaced = true
			}
		}
		if !replaced {
			// Overlay rules go first so they can pre-empt built-in ones.
			base.Rules = append([]Rule{r}, base.Rules...)
		}
	}
	if len(ov.Disable) > 0 {
		kept := base.Rules[:0]
		for _, r := range base.Rules {
			off := false
			for _, id := range ov.Disable {
				if id == r.ID {
					off = true
				}
			}
			if !off {
				kept = append(kept, r)
			}
		}
		base.Rules = kept
	}
}

func build(f file) (*Policy, error) {
	p := &Policy{
		Profile: f.Profile, Verified: f.Verified, Timeline: f.Timeline,
		References: f.References, Algorithms: f.Algorithms, rules: f.Rules,
		index: map[string]*Algorithm{},
	}
	for i := range p.Algorithms {
		a := &p.Algorithms[i]
		if a.Name == "" || a.Status == "" {
			return nil, fmt.Errorf("policy: algorithm entry %d needs name and status", i)
		}
		for _, n := range append([]string{a.Name}, a.Aliases...) {
			k := Normalize(n)
			if prev, ok := p.index[k]; ok && prev != a {
				return nil, fmt.Errorf("policy: name %q is used by both %s and %s", n, prev.Name, a.Name)
			}
			p.index[k] = a
		}
	}
	seen := map[string]bool{}
	for _, r := range p.rules {
		if r.ID == "" {
			return nil, fmt.Errorf("policy: rule without id")
		}
		if seen[r.ID] {
			return nil, fmt.Errorf("policy: duplicate rule id %s", r.ID)
		}
		seen[r.ID] = true
	}
	return p, nil
}

// Normalize reduces an algorithm name to a comparison key: the part before
// any "@vendor" suffix, lower-cased, letters and digits only.
func Normalize(name string) string {
	if i := strings.IndexByte(name, '@'); i > 0 {
		name = name[:i]
	}
	var b strings.Builder
	for _, r := range strings.ToLower(name) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// Lookup finds a catalog entry by name or alias.
func (p *Policy) Lookup(name string) (*Algorithm, bool) {
	k := Normalize(name)
	if k == "" {
		return nil, false
	}
	if a, ok := p.index[k]; ok {
		return a, true
	}
	// AES with any mode suffix the catalog does not list.
	for _, size := range []string{"128", "192", "256"} {
		if strings.HasPrefix(k, "aes"+size) {
			if strings.Contains(k, "ecb") {
				return p.index["aesecb"], p.index["aesecb"] != nil
			}
			a, ok := p.index["aes"+size]
			return a, ok
		}
	}
	return nil, false
}

// Classification is the policy's view of one asset.
type Classification struct {
	Canonical string
	Primitive string
	Status    string
	NIST      string
	Category  int
	Note      string
	Known     bool
}

// Classify maps an asset to its quantum status and NIST approval status.
// Assets without an algorithm (libraries, keystores) get an empty status.
func (p *Policy) Classify(a model.Asset) Classification {
	if a.Algorithm == "" {
		return Classification{}
	}
	alg, ok := p.Lookup(a.Algorithm)
	if !ok {
		return Classification{Canonical: a.Algorithm, Status: StatusUnknown}
	}
	c := Classification{
		Canonical: alg.Name, Primitive: alg.Primitive, Status: alg.Status,
		NIST: alg.NIST, Category: alg.Category, Note: alg.Note, Known: true,
	}
	if alg.MinBits > 0 && a.KeySize > 0 && a.KeySize < alg.MinBits {
		c.Status = StatusBroken
		c.NIST = "disallowed"
		c.Note = fmt.Sprintf("%d-bit key is below the %d-bit minimum.", a.KeySize, alg.MinBits)
	}
	return c
}

// Rules returns the active rules in evaluation order.
func (p *Policy) Rules() []Rule { return p.rules }

// Rule returns one rule by id.
func (p *Policy) Rule(id string) (Rule, bool) {
	for _, r := range p.rules {
		if strings.EqualFold(r.ID, id) {
			return r, true
		}
	}
	return Rule{}, false
}

// ResolveReferences turns reference keys into their full text.
func (p *Policy) ResolveReferences(keys []string) []string {
	out := make([]string, 0, len(keys))
	for _, k := range keys {
		if v, ok := p.References[k]; ok {
			out = append(out, v)
		} else {
			out = append(out, k)
		}
	}
	return out
}
