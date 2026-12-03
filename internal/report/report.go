// Package report renders scan results as a terminal table, JSON, SARIF,
// Markdown or a self-contained HTML page.
package report

import (
	"encoding/json"
	"fmt"
	"io"
	"sort"
	"time"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

// Formats lists the supported output formats.
var Formats = []string{"table", "json", "sarif", "markdown", "html"}

// PolicyInfo identifies the policy the findings came from.
type PolicyInfo struct {
	Profile        string `json:"profile"`
	Verified       string `json:"standardsVerified"`
	DeprecateAfter int    `json:"deprecateAfter"`
	DisallowAfter  int    `json:"disallowAfter"`
}

// InventoryItem is an asset with the policy's classification.
type InventoryItem struct {
	model.Asset
	QuantumStatus string `json:"quantumStatus,omitempty"`
	NISTStatus    string `json:"nistStatus,omitempty"`
}

// RuleInfo describes a policy rule for formats that list rules (SARIF).
type RuleInfo struct {
	ID        string
	Title     string
	Summary   string // plain-language explanation (HTML report)
	Severity  model.Severity
	Rationale string
	Help      string
}

// Result is everything a report needs.
type Result struct {
	ToolVersion string          `json:"toolVersion"`
	Generated   time.Time       `json:"generated"`
	Targets     []string        `json:"targets"`
	Policy      PolicyInfo      `json:"policy"`
	Summary     Summary         `json:"summary"`
	Findings    []model.Finding `json:"findings"`
	Gaps        []model.Gap     `json:"gaps"`
	Inventory   []InventoryItem `json:"inventory"`
	Rules       []RuleInfo      `json:"-"`
}

// Summary counts findings and assets.
type Summary struct {
	Assets          int            `json:"assets"`
	BySeverity      map[string]int `json:"findingsBySeverity"`
	ByQuantumStatus map[string]int `json:"assetsByQuantumStatus"`
}

// Summarize fills r.Summary from the findings and inventory.
func (r *Result) Summarize() {
	s := Summary{Assets: len(r.Inventory), BySeverity: map[string]int{}, ByQuantumStatus: map[string]int{}}
	for _, f := range r.Findings {
		s.BySeverity[f.Severity.String()]++
	}
	for _, it := range r.Inventory {
		if it.QuantumStatus != "" {
			s.ByQuantumStatus[it.QuantumStatus]++
		}
	}
	r.Summary = s
}

// MaxSeverity returns the highest finding severity and whether there are
// any findings.
func (r Result) MaxSeverity() (model.Severity, bool) {
	max, any := model.Info, false
	for _, f := range r.Findings {
		any = true
		if f.Severity > max {
			max = f.Severity
		}
	}
	return max, any
}

// Write renders the result in the given format.
func Write(w io.Writer, format string, r Result) error {
	if r.Findings == nil {
		r.Findings = []model.Finding{}
	}
	if r.Gaps == nil {
		r.Gaps = []model.Gap{}
	}
	switch format {
	case "table", "":
		return writeTable(w, r)
	case "json":
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(r)
	case "sarif":
		return writeSARIF(w, r)
	case "markdown", "md":
		return writeMarkdown(w, r)
	case "html":
		return writeHTML(w, r)
	}
	return fmt.Errorf("unknown format %q (want one of %v)", format, Formats)
}

// group is the findings of one rule at one severity.
type group struct {
	RuleID   string
	Title    string
	Severity model.Severity
	Findings []model.Finding
}

// groups orders findings by severity (highest first) then rule.
func groups(fs []model.Finding) []group {
	idx := map[string]int{}
	var out []group
	for _, f := range fs {
		key := f.Severity.String() + "|" + f.RuleID
		i, ok := idx[key]
		if !ok {
			i = len(out)
			idx[key] = i
			out = append(out, group{RuleID: f.RuleID, Title: f.Title, Severity: f.Severity})
		}
		out[i].Findings = append(out[i].Findings, f)
	}
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].Severity != out[j].Severity {
			return out[i].Severity > out[j].Severity
		}
		return out[i].RuleID < out[j].RuleID
	})
	return out
}

// remediations returns the distinct remediation texts of a group in first
// seen order, each with the contexts it applies to.
func remediations(g group) []struct{ Text, Contexts string } {
	var order []string
	ctx := map[string][]string{}
	for _, f := range g.Findings {
		if _, ok := ctx[f.Remediation]; !ok {
			order = append(order, f.Remediation)
		}
		c := f.Asset.Context
		if c == "" {
			c = "general"
		}
		dup := false
		for _, e := range ctx[f.Remediation] {
			if e == c {
				dup = true
			}
		}
		if !dup {
			ctx[f.Remediation] = append(ctx[f.Remediation], c)
		}
	}
	out := make([]struct{ Text, Contexts string }, 0, len(order))
	for _, t := range order {
		cs := ctx[t]
		sort.Strings(cs)
		label := ""
		for i, c := range cs {
			if i > 0 {
				label += ", "
			}
			label += c
		}
		out = append(out, struct{ Text, Contexts string }{t, label})
	}
	return out
}

func severityCounts(s Summary) string {
	out := ""
	for _, name := range []string{"critical", "high", "medium", "low", "info"} {
		if out != "" {
			out += ", "
		}
		out += fmt.Sprintf("%d %s", s.BySeverity[name], name)
	}
	return out
}

// assetNote adds facts about an asset that change how to read a finding.
func assetNote(a model.Asset) string {
	if a.Props["chain_verified"] == "false" {
		return " (certificate chain did not verify)"
	}
	return ""
}

const disclaimer = "This report covers only what was scanned. An absence of findings is not evidence that a system is ready for post-quantum cryptography."
