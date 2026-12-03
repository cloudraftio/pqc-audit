package policy

import (
	"sort"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

func contains(list []string, v string) bool {
	for _, x := range list {
		if strings.EqualFold(x, v) {
			return true
		}
	}
	return false
}

func (p *Policy) matches(m Match, a model.Asset, c Classification) bool {
	if len(m.Status) > 0 && !contains(m.Status, c.Status) {
		return false
	}
	if len(m.NIST) > 0 && !contains(m.NIST, c.NIST) {
		return false
	}
	if len(m.Kind) > 0 && !contains(m.Kind, string(a.Kind)) {
		return false
	}
	if len(m.Primitive) > 0 && !contains(m.Primitive, c.Primitive) {
		return false
	}
	if len(m.Context) > 0 && !contains(m.Context, a.Context) {
		return false
	}
	if len(m.Usage) > 0 {
		u := string(a.Usage)
		if u == "" {
			u = string(model.UsageUnknown)
		}
		if !contains(m.Usage, u) {
			return false
		}
	}
	if len(m.Algorithm) > 0 {
		ok := false
		for _, name := range m.Algorithm {
			if Normalize(name) == Normalize(c.Canonical) {
				ok = true
			}
		}
		if !ok {
			return false
		}
	}
	for k, want := range m.Props {
		if !contains(want, a.Props[k]) {
			return false
		}
	}
	if m.SelfSigned != nil {
		if a.Cert == nil || a.Cert.SelfSigned != *m.SelfSigned {
			return false
		}
	}
	if m.IsCA != nil {
		if a.Cert == nil || a.Cert.IsCA != *m.IsCA {
			return false
		}
	}
	if m.CertValidAfter != "" {
		if a.Cert == nil {
			return false
		}
		year := p.Timeline.DisallowAfter
		if m.CertValidAfter == "deprecate" {
			year = p.Timeline.DeprecateAfter
		}
		if a.Cert.NotAfter.Year() <= year {
			return false
		}
	}
	if m.Known != nil {
		if a.Algorithm == "" || c.Known != *m.Known {
			return false
		}
	}
	return true
}

// Evaluate applies the rules to the assets. For each asset only the first
// matching rule of each class produces a finding. Findings from
// low-confidence assets are capped at medium severity.
func (p *Policy) Evaluate(assets []model.Asset) []model.Finding {
	var out []model.Finding
	for _, a := range assets {
		c := p.Classify(a)
		done := map[string]bool{}
		for _, r := range p.rules {
			class := r.Class
			if class == "" {
				class = r.ID
			}
			if done[class] || !p.matches(r.Match, a, c) {
				continue
			}
			done[class] = true
			sev := r.Severity
			if a.Confidence == model.ConfidenceLow && sev > model.Medium {
				sev = model.Medium
			}
			rem := strings.TrimSpace(r.Remediation.Default)
			if v, ok := r.Remediation.Contexts[a.Context]; ok {
				rem = strings.TrimSpace(v)
			}
			rationale := strings.TrimSpace(r.Rationale)
			if c.Note != "" {
				rationale += " " + c.Note
			}
			out = append(out, model.Finding{
				RuleID: r.ID, Title: r.Title, Severity: sev,
				Status: c.Status, NIST: c.NIST,
				Rationale: rationale, Remediation: rem,
				References: p.ResolveReferences(r.References),
				Asset:      a,
			})
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		if out[i].RuleID != out[j].RuleID {
			return out[i].RuleID < out[j].RuleID
		}
		return out[i].Asset.Name < out[j].Asset.Name
	})
	return out
}
