package report

import (
	"encoding/json"
	"io"
	"path/filepath"

	"github.com/cloudraftio/pqc-audit/internal/model"
)

type sarifText struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name"`
	ShortDescription sarifText      `json:"shortDescription"`
	FullDescription  sarifText      `json:"fullDescription"`
	Help             sarifText      `json:"help"`
	DefaultConfig    map[string]any `json:"defaultConfiguration"`
	Properties       map[string]any `json:"properties,omitempty"`
}

type sarifLocation struct {
	Physical *sarifPhysical `json:"physicalLocation,omitempty"`
	Logical  []sarifLogical `json:"logicalLocations,omitempty"`
}

type sarifPhysical struct {
	Artifact struct {
		URI string `json:"uri"`
	} `json:"artifactLocation"`
	Region *struct {
		StartLine int `json:"startLine"`
	} `json:"region,omitempty"`
}

type sarifLogical struct {
	FullyQualifiedName string `json:"fullyQualifiedName"`
	Kind               string `json:"kind"`
}

type sarifResult struct {
	RuleID     string            `json:"ruleId"`
	Level      string            `json:"level"`
	Message    sarifText         `json:"message"`
	Locations  []sarifLocation   `json:"locations"`
	Properties map[string]string `json:"properties,omitempty"`
}

func sarifLevel(s model.Severity) string {
	switch {
	case s >= model.High:
		return "error"
	case s == model.Medium:
		return "warning"
	}
	return "note"
}

// GitHub code scanning reads security-severity as a CVSS-like score.
func securitySeverity(s model.Severity) string {
	return map[model.Severity]string{model.Critical: "9.5", model.High: "8.0", model.Medium: "5.5", model.Low: "3.0", model.Info: "0.0"}[s]
}

func sarifLoc(l model.Location) sarifLocation {
	if l.Type == model.LocFile {
		p := &sarifPhysical{}
		p.Artifact.URI = filepath.ToSlash(l.Path)
		if l.Line > 0 {
			p.Region = &struct {
				StartLine int `json:"startLine"`
			}{l.Line}
		}
		return sarifLocation{Physical: p}
	}
	kind := "resource"
	if l.Type == model.LocEndpoint {
		kind = "service"
	}
	return sarifLocation{Logical: []sarifLogical{{FullyQualifiedName: l.Path, Kind: kind}}}
}

// writeSARIF emits SARIF 2.1.0. Informational findings are left out so code
// scanning dashboards only show things that need a decision. Each location
// of a finding becomes its own result.
func writeSARIF(w io.Writer, r Result) error {
	used := map[string]bool{}
	results := []sarifResult{}
	for _, f := range r.Findings {
		if f.Severity == model.Info {
			continue
		}
		used[f.RuleID] = true
		for _, l := range f.Asset.Locations {
			results = append(results, sarifResult{
				RuleID: f.RuleID, Level: sarifLevel(f.Severity),
				Message:   sarifText{Text: f.Title + ": " + f.Asset.Name + ". " + f.Remediation},
				Locations: []sarifLocation{sarifLoc(l)},
				Properties: map[string]string{
					"quantumStatus": f.Status, "confidence": string(f.Asset.Confidence), "severity": f.Severity.String(),
				},
			})
		}
	}
	rules := []sarifRule{}
	for _, ri := range r.Rules {
		if !used[ri.ID] {
			continue
		}
		rules = append(rules, sarifRule{
			ID: ri.ID, Name: ri.ID,
			ShortDescription: sarifText{Text: ri.Title},
			FullDescription:  sarifText{Text: ri.Rationale},
			Help:             sarifText{Text: ri.Help},
			DefaultConfig:    map[string]any{"level": sarifLevel(ri.Severity)},
			Properties:       map[string]any{"security-severity": securitySeverity(ri.Severity), "tags": []string{"security", "cryptography", "post-quantum"}},
		})
	}
	doc := map[string]any{
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"version": "2.1.0",
		"runs": []any{map[string]any{
			"tool": map[string]any{"driver": map[string]any{
				"name": "pqcaudit", "version": r.ToolVersion,
				"informationUri": "https://github.com/cloudraftio/pqc-audit",
				"rules":          rules,
			}},
			"results": results,
		}},
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(doc)
}
