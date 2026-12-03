package report

import (
	_ "embed"
	"fmt"
	"html/template"
	"io"
	"regexp"
	"sort"
	"strings"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

//go:embed html.tmpl
var htmlSource string

var htmlTemplate = template.Must(template.New("report").Parse(htmlSource))

const htmlMaxLocations = 5

// severityText is the plain-language reading of each severity.
type severityText struct {
	Label   string // short call to action
	Meaning string
}

func severityGuide(p PolicyInfo) map[model.Severity]severityText {
	return map[model.Severity]severityText{
		model.Critical: {"Fix now", "Broken or attackable with today's ordinary computers. Treat it as an urgent security issue."},
		model.High:     {"Fix soon", "Data protected this way can be recorded today and decrypted once a large quantum computer exists (\"harvest now, decrypt later\"), or the item outlives NIST's deadlines."},
		model.Medium:   {"Plan the migration", fmt.Sprintf("Safe today but breakable by a future quantum computer. NIST deprecates it after %d and disallows it after %d.", p.DeprecateAfter, p.DisallowAfter)},
		model.Low:      {"Review", "Lower risk, uncertain, or a prerequisite for the migration (for example an outdated library). Review it when convenient."},
		model.Info:     {"No action", "Already uses post-quantum or hybrid protection, or could not be classified. Shown for completeness."},
	}
}

// quantumGlossary explains the quantum status labels in plain words.
var quantumGlossary = []struct{ Status, Meaning string }{
	{"broken", "Insecure today, even without a quantum computer."},
	{"weak", "Weaker than current guidance, but not practically broken."},
	{"quantum-vulnerable", "Secure today, but a large enough quantum computer could break it."},
	{"hybrid", "Combines classical and post-quantum protection. This is the recommended transition setup."},
	{"quantum-safe", "No known quantum attack against it."},
	{"neutral", "A protocol whose safety depends on how it is configured. See the related findings."},
}

type htmlFix struct {
	Contexts string
	Text     template.HTML
}

type htmlRef struct{ Title, URL string }

type htmlAsset struct {
	Name, Extra, Status, NIST, Confidence string
	Locations                             []string
	More                                  int
}

type htmlGroup struct {
	Anchor, RuleID, Title, Severity, Label string
	Summary, Rationale                     string
	Fixes                                  []htmlFix
	Assets                                 []htmlAsset
	References                             []htmlRef
}

type htmlCard struct {
	Severity, Label, Meaning string
	Count                    int
}

type htmlBar struct {
	Status, Meaning string
	Count           int
	Percent         int
}

type htmlView struct {
	Result
	GeneratedText, Tone, Headline, Lead string
	Cards                               []htmlCard
	Bars                                []htmlBar
	Actionable, Informational           []htmlGroup
	Glossary                            []htmlBar
	Disclaimer                          string
}

var codeSpan = regexp.MustCompile("`([^`]+)`")

// inlineCode escapes s and turns `backtick` spans into <code> elements.
func inlineCode(s string) template.HTML {
	esc := template.HTMLEscapeString(s)
	return template.HTML(codeSpan.ReplaceAllString(esc, "<code>$1</code>"))
}

func splitReference(ref string) htmlRef {
	if i := strings.LastIndex(ref, " — "); i >= 0 {
		url := strings.TrimSpace(ref[i+len(" — "):])
		if strings.HasPrefix(url, "https://") || strings.HasPrefix(url, "http://") {
			return htmlRef{Title: strings.TrimSpace(ref[:i]), URL: url}
		}
	}
	return htmlRef{Title: ref}
}

func ruleInfo(r Result, id string) (RuleInfo, bool) {
	for _, ri := range r.Rules {
		if ri.ID == id {
			return ri, true
		}
	}
	return RuleInfo{}, false
}

func buildHTMLGroup(r Result, g group, guide map[model.Severity]severityText) htmlGroup {
	first := g.Findings[0]
	ri, _ := ruleInfo(r, g.RuleID)
	shared := first.Rationale
	if ri.Rationale != "" {
		shared = ri.Rationale
	}
	hg := htmlGroup{
		Anchor: strings.ToLower(g.Severity.String() + "-" + g.RuleID), RuleID: g.RuleID, Title: g.Title,
		Severity: g.Severity.String(), Label: guide[g.Severity].Label,
		Summary: ri.Summary, Rationale: shared,
	}
	for _, rem := range remediations(g) {
		text := strings.TrimSpace(rem.Text)
		if text == "" {
			text = ri.Help
		}
		if text == "" {
			continue
		}
		hg.Fixes = append(hg.Fixes, htmlFix{Contexts: rem.Contexts, Text: inlineCode(text)})
	}
	if len(hg.Fixes) == 1 {
		hg.Fixes[0].Contexts = ""
	}
	for _, f := range g.Findings {
		a := htmlAsset{Name: f.Asset.Name, Status: dash(f.Status), NIST: dash(f.NIST), Confidence: dash(string(f.Asset.Confidence))}
		var extra []string
		if note := strings.TrimSpace(assetNote(f.Asset)); note != "" {
			extra = append(extra, strings.Trim(note, "()"))
		}
		// Per-asset detail the policy appended to the rule's rationale.
		if e := strings.TrimSpace(strings.TrimPrefix(f.Rationale, shared)); e != "" && e != strings.TrimSpace(f.Rationale) {
			extra = append(extra, e)
		}
		a.Extra = strings.Join(extra, " ")
		for i, l := range f.Asset.Locations {
			if i == htmlMaxLocations {
				a.More = len(f.Asset.Locations) - htmlMaxLocations
				break
			}
			a.Locations = append(a.Locations, l.String())
		}
		hg.Assets = append(hg.Assets, a)
	}
	for _, ref := range first.References {
		hg.References = append(hg.References, splitReference(ref))
	}
	return hg
}

func buildHTMLView(r Result) htmlView {
	guide := severityGuide(r.Policy)
	v := htmlView{Result: r, Disclaimer: disclaimer}
	if !r.Generated.IsZero() {
		v.GeneratedText = r.Generated.UTC().Format("2 January 2006, 15:04 UTC")
	}

	for _, s := range []model.Severity{model.Critical, model.High, model.Medium, model.Low, model.Info} {
		v.Cards = append(v.Cards, htmlCard{Severity: s.String(), Label: guide[s].Label, Meaning: guide[s].Meaning, Count: r.Summary.BySeverity[s.String()]})
	}

	n := func(s model.Severity) int { return r.Summary.BySeverity[s.String()] }
	plural := func(c int, one, many string) string {
		if c == 1 {
			return fmt.Sprintf("%d %s", c, one)
		}
		return fmt.Sprintf("%d %s", c, many)
	}
	switch {
	case n(model.Critical) > 0:
		v.Tone, v.Headline = "critical", "Urgent action needed"
		v.Lead = plural(n(model.Critical), "issue is", "issues are") + " exploitable with today's computers and should be fixed first."
	case n(model.High) > 0:
		v.Tone, v.Headline = "high", "Action needed"
		v.Lead = plural(n(model.High), "issue leaves", "issues leave") + " data exposed to future quantum attacks. Fix these soon."
	case n(model.Medium)+n(model.Low) > 0:
		v.Tone, v.Headline = "medium", "Plan your post-quantum migration"
		v.Lead = "Nothing urgent was found, but some cryptography will need to be replaced before NIST's deadlines."
	default:
		v.Tone, v.Headline = "ok", "No issues found in what was scanned"
		v.Lead = "Keep in mind that this covers only the targets listed below."
	}

	total := 0
	for _, c := range r.Summary.ByQuantumStatus {
		total += c
	}
	for _, gl := range quantumGlossary {
		v.Glossary = append(v.Glossary, htmlBar{Status: gl.Status, Meaning: gl.Meaning})
		if c := r.Summary.ByQuantumStatus[gl.Status]; c > 0 && total > 0 {
			v.Bars = append(v.Bars, htmlBar{Status: gl.Status, Meaning: gl.Meaning, Count: c, Percent: c * 100 / total})
		}
	}
	// Statuses the glossary does not know about (from a custom policy).
	var extra []string
	for k := range r.Summary.ByQuantumStatus {
		known := false
		for _, gl := range quantumGlossary {
			known = known || gl.Status == k
		}
		if !known {
			extra = append(extra, k)
		}
	}
	sort.Strings(extra)
	for _, k := range extra {
		c := r.Summary.ByQuantumStatus[k]
		v.Bars = append(v.Bars, htmlBar{Status: k, Count: c, Percent: c * 100 / total})
	}

	for _, g := range groups(r.Findings) {
		hg := buildHTMLGroup(r, g, guide)
		if g.Severity == model.Info {
			v.Informational = append(v.Informational, hg)
		} else {
			v.Actionable = append(v.Actionable, hg)
		}
	}
	return v
}

func writeHTML(w io.Writer, r Result) error {
	return htmlTemplate.Execute(w, buildHTMLView(r))
}
