package report

import (
	"fmt"
	"io"
	"sort"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

const (
	tableMaxAssets    = 10
	tableMaxLocations = 3
	wrapWidth         = 96
)

func wrap(text, indent string) string {
	var b strings.Builder
	line := indent
	for _, word := range strings.Fields(text) {
		if len(line)+len(word)+1 > wrapWidth && strings.TrimSpace(line) != "" {
			b.WriteString(strings.TrimRight(line, " ") + "\n")
			line = indent
		}
		line += word + " "
	}
	b.WriteString(strings.TrimRight(line, " "))
	return b.String()
}

func locationList(locs []model.Location, max int) string {
	parts := make([]string, 0, max)
	for i, l := range locs {
		if i == max {
			parts = append(parts, fmt.Sprintf("+%d more", len(locs)-max))
			break
		}
		if len(l.Detail) > 48 {
			l.Detail = l.Detail[:48] + "…"
		}
		parts = append(parts, l.String())
	}
	return strings.Join(parts, "; ")
}

func writeTable(w io.Writer, r Result) error {
	var b strings.Builder
	fmt.Fprintf(&b, "pqcaudit %s — policy %q, standards verified %s\n", r.ToolVersion, r.Policy.Profile, r.Policy.Verified)
	fmt.Fprintf(&b, "Targets: %s\n", strings.Join(r.Targets, ", "))
	fmt.Fprintf(&b, "Assets:  %d   Findings: %s\n", r.Summary.Assets, severityCounts(r.Summary))

	info := 0
	for _, g := range groups(r.Findings) {
		if g.Severity == model.Info {
			info += len(g.Findings)
			continue
		}
		noun := "assets"
		if len(g.Findings) == 1 {
			noun = "asset"
		}
		fmt.Fprintf(&b, "\n%-8s %s  %s  (%d %s)\n", strings.ToUpper(g.Severity.String()), g.RuleID, g.Title, len(g.Findings), noun)
		for i, f := range g.Findings {
			if i == tableMaxAssets {
				fmt.Fprintf(&b, "  … and %d more (use --format json or markdown for the full list)\n", len(g.Findings)-tableMaxAssets)
				break
			}
			fmt.Fprintf(&b, "  - %s%s\n      %s\n", f.Asset.Name, assetNote(f.Asset), locationList(f.Asset.Locations, tableMaxLocations))
		}
		rems := remediations(g)
		for _, rem := range rems {
			label := "Fix"
			if len(rems) > 1 {
				label = "Fix (" + rem.Contexts + ")"
			}
			fmt.Fprintf(&b, "%s\n", wrap(label+": "+rem.Text, "  "))
		}
	}
	if len(r.Findings) == 0 {
		b.WriteString("\nNo findings.\n")
	}
	if info > 0 {
		fmt.Fprintf(&b, "\n%d informational finding(s) not shown (use --format json or markdown).\n", info)
	}

	if len(r.Summary.ByQuantumStatus) > 0 {
		keys := make([]string, 0, len(r.Summary.ByQuantumStatus))
		for k := range r.Summary.ByQuantumStatus {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		parts := make([]string, 0, len(keys))
		for _, k := range keys {
			parts = append(parts, fmt.Sprintf("%s %d", k, r.Summary.ByQuantumStatus[k]))
		}
		fmt.Fprintf(&b, "\nAssets by quantum status: %s\n", strings.Join(parts, ", "))
	}
	if len(r.Gaps) > 0 {
		fmt.Fprintf(&b, "\nNot scanned (%d):\n", len(r.Gaps))
		for _, g := range r.Gaps {
			fmt.Fprintf(&b, "  - %s: %s\n", g.Target, g.Message)
		}
	}
	fmt.Fprintf(&b, "\n%s\n", wrap(disclaimer, ""))
	_, err := io.WriteString(w, b.String())
	return err
}
