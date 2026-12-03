package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

func mdEscape(s string) string {
	s = strings.ReplaceAll(s, "|", `\|`)
	return strings.ReplaceAll(s, "\n", " ")
}

func mdLocations(locs []model.Location) string {
	parts := make([]string, 0, len(locs))
	for i, l := range locs {
		if i == 5 {
			parts = append(parts, fmt.Sprintf("+%d more", len(locs)-5))
			break
		}
		parts = append(parts, "`"+l.Path+lineSuffix(l)+"`"+detailSuffix(l))
	}
	return mdEscape(strings.Join(parts, "<br>"))
}

func lineSuffix(l model.Location) string {
	if l.Line > 0 {
		return fmt.Sprintf(":%d", l.Line)
	}
	return ""
}

func detailSuffix(l model.Location) string {
	if l.Detail != "" {
		return " (" + l.Detail + ")"
	}
	return ""
}

func writeMarkdown(w io.Writer, r Result) error {
	var b strings.Builder
	b.WriteString("# Post-quantum cryptography audit\n\n")
	fmt.Fprintf(&b, "- **Generated:** %s by pqcaudit %s\n", r.Generated.UTC().Format("2006-01-02 15:04 UTC"), r.ToolVersion)
	fmt.Fprintf(&b, "- **Targets:** %s\n", strings.Join(r.Targets, ", "))
	fmt.Fprintf(&b, "- **Policy:** `%s`, standards last verified %s. Quantum-vulnerable public-key algorithms are deprecated after %d and disallowed after %d (NIST IR 8547).\n",
		r.Policy.Profile, r.Policy.Verified, r.Policy.DeprecateAfter, r.Policy.DisallowAfter)
	fmt.Fprintf(&b, "\n> %s\n", disclaimer)

	b.WriteString("\n## Summary\n\n| Severity | Findings |\n|---|---|\n")
	for _, name := range []string{"critical", "high", "medium", "low", "info"} {
		fmt.Fprintf(&b, "| %s | %d |\n", name, r.Summary.BySeverity[name])
	}
	fmt.Fprintf(&b, "\n%d cryptographic assets were inventoried.\n", r.Summary.Assets)
	if len(r.Summary.ByQuantumStatus) > 0 {
		keys := make([]string, 0, len(r.Summary.ByQuantumStatus))
		for k := range r.Summary.ByQuantumStatus {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		b.WriteString("\n| Quantum status | Assets |\n|---|---|\n")
		for _, k := range keys {
			fmt.Fprintf(&b, "| %s | %d |\n", k, r.Summary.ByQuantumStatus[k])
		}
	}

	b.WriteString("\n## Findings\n")
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
	}
	for _, g := range groups(r.Findings) {
		first := g.Findings[0]
		fmt.Fprintf(&b, "\n### %s · %s — %s\n\n", strings.ToUpper(g.Severity.String()), g.RuleID, g.Title)
		// The rule rationale is the part shared by every finding in the group.
		fmt.Fprintf(&b, "%s\n\n", ruleRationale(r, g.RuleID, first.Rationale))
		b.WriteString("**How to fix**\n\n")
		rems := remediations(g)
		for _, rem := range rems {
			if len(rems) > 1 {
				fmt.Fprintf(&b, "- *%s:* %s\n", rem.Contexts, rem.Text)
			} else {
				fmt.Fprintf(&b, "%s\n", rem.Text)
			}
		}
		b.WriteString("\n| Asset | Quantum status | Confidence | Where |\n|---|---|---|---|\n")
		shared := ruleRationale(r, g.RuleID, first.Rationale)
		for _, f := range g.Findings {
			name := f.Asset.Name + assetNote(f.Asset)
			// Per-asset detail the policy appended to the rule's rationale
			// (for example "1024-bit key is below the 2048-bit minimum").
			if extra := strings.TrimSpace(strings.TrimPrefix(f.Rationale, shared)); extra != "" && extra != strings.TrimSpace(f.Rationale) {
				name += "<br>" + extra
			}
			fmt.Fprintf(&b, "| %s | %s | %s | %s |\n", mdEscape(name), f.Status, f.Asset.Confidence, mdLocations(f.Asset.Locations))
		}
		b.WriteString("\nReferences:\n\n")
		for _, ref := range first.References {
			fmt.Fprintf(&b, "- %s\n", ref)
		}
	}

	b.WriteString("\n## Not covered\n\n")
	if len(r.Gaps) == 0 {
		b.WriteString("Every requested target was scanned.\n")
	} else {
		b.WriteString("These could not be scanned:\n\n")
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "- `%s`: %s\n", g.Target, g.Message)
		}
	}
	b.WriteString("\npqcaudit does not inspect compiled binaries, password-protected keystores, cloud KMS or HSM keys, or anything outside the targets above. Source code findings come from text patterns and are low confidence.\n")

	b.WriteString("\n## Inventory\n\n| Kind | Asset | Quantum status | NIST status | Locations |\n|---|---|---|---|---|\n")
	for _, it := range r.Inventory {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %d |\n", it.Kind, mdEscape(it.Name), dash(it.QuantumStatus), dash(it.NISTStatus), len(it.Locations))
	}
	b.WriteString("\n---\n\nBrought to you by [CloudRaft](https://www.cloudraft.io). Source code, issues and documentation: [github.com/cloudraftio/pqc-audit](https://github.com/cloudraftio/pqc-audit).\n")
	_, err := io.WriteString(w, b.String())
	return err
}

func dash(s string) string {
	if s == "" {
		return "–"
	}
	return s
}

func ruleRationale(r Result, id, fallback string) string {
	for _, ri := range r.Rules {
		if ri.ID == id {
			return ri.Rationale
		}
	}
	return fallback
}
