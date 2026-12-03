// Package source scans application source trees for cryptographic API use
// and cryptographic library dependencies. Matching is textual, so every
// asset it reports from code is low confidence.
package source

import (
	"bufio"
	"bytes"
	"context"
	_ "embed"
	"fmt"
	iofs "io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	fsscan "github.com/cloudraftio/pqc-audit/internal/scanner/fs"
)

//go:embed data/rules.yaml
var embedded []byte

const (
	sourceName  = "source"
	maxFileSize = 2 << 20
)

// Rule is one source detection rule.
type Rule struct {
	ID        string   `yaml:"id"`
	Languages []string `yaml:"languages"`
	Pattern   string   `yaml:"pattern"`
	Algorithm string   `yaml:"algorithm"`
	Usage     string   `yaml:"usage"`
	re        *regexp.Regexp
}

var languageByExt = map[string]string{
	".go": "go", ".py": "python",
	".java": "java", ".kt": "java", ".kts": "java", ".scala": "java",
	".js": "javascript", ".mjs": "javascript", ".cjs": "javascript", ".jsx": "javascript",
	".ts": "javascript", ".tsx": "javascript",
	".c": "c", ".h": "c", ".cc": "c", ".cpp": "c", ".cxx": "c", ".hpp": "c",
	".rs": "rust", ".cs": "csharp",
}

var skipDirs = map[string]bool{
	"vendor": true, "target": true, "dist": true, "build": true, ".venv": true, "venv": true,
	"__pycache__": true, ".idea": true, ".vscode": true, "third_party": true,
}

// LoadRules parses and compiles the embedded rules.
func LoadRules() ([]Rule, error) {
	var f struct {
		Rules []Rule `yaml:"rules"`
	}
	if err := yaml.Unmarshal(embedded, &f); err != nil {
		return nil, fmt.Errorf("source rules: %w", err)
	}
	for i := range f.Rules {
		re, err := regexp.Compile(f.Rules[i].Pattern)
		if err != nil {
			return nil, fmt.Errorf("source rule %s: %w", f.Rules[i].ID, err)
		}
		f.Rules[i].re = re
	}
	return f.Rules, nil
}

type srcScanner struct {
	root     string
	excludes []string
}

// New returns a source scanner for the tree at root.
func New(root string, excludes []string) scanner.Scanner {
	return &srcScanner{root: root, excludes: excludes}
}

func (s *srcScanner) Name() string { return "source:" + s.root }

func (s *srcScanner) Scan(ctx context.Context, emit func(model.Asset), gap func(model.Gap)) error {
	rules, err := LoadRules()
	if err != nil {
		return err
	}
	byLang := map[string][]Rule{}
	for _, r := range rules {
		for _, l := range r.Languages {
			byLang[l] = append(byLang[l], r)
		}
	}
	root, err := filepath.EvalSymlinks(s.root)
	if err != nil {
		return err
	}
	return filepath.WalkDir(root, func(path string, d iofs.DirEntry, err error) error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err != nil {
			gap(model.Gap{Target: path, Message: "not readable: " + err.Error()})
			if d != nil && d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if path != root && (fsscan.SkipDirNames[d.Name()] || skipDirs[d.Name()] || fsscan.Excluded(s.excludes, rel)) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || fsscan.Excluded(s.excludes, rel) {
			return nil
		}
		base := d.Name()
		lang, isSource := languageByExt[strings.ToLower(filepath.Ext(base))]
		manifest := isManifest(base)
		if !isSource && !manifest {
			return nil
		}
		if strings.HasSuffix(base, ".min.js") {
			return nil
		}
		info, err := d.Info()
		if err != nil || info.Size() == 0 || info.Size() > maxFileSize {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			gap(model.Gap{Target: path, Message: "not readable: " + err.Error()})
			return nil
		}
		if manifest {
			for _, a := range parseManifest(base, data, model.Location{Type: model.LocFile, Path: path}) {
				emit(a)
			}
		}
		if isSource {
			scanSource(path, lang, data, byLang[lang], emit)
		}
		return nil
	})
}

func isComment(lang, trimmed string) bool {
	if lang == "python" {
		return strings.HasPrefix(trimmed, "#")
	}
	return strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, "/*") || strings.HasPrefix(trimmed, "*")
}

func scanSource(path, lang string, data []byte, rules []Rule, emit func(model.Asset)) {
	if bytes.IndexByte(data[:min(len(data), 1024)], 0) >= 0 {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		trimmed := strings.TrimSpace(text)
		if trimmed == "" || isComment(lang, trimmed) {
			continue
		}
		for _, r := range rules {
			if !r.re.MatchString(text) {
				continue
			}
			usage := model.Usage(r.Usage)
			if usage == "" {
				usage = model.UsageUnknown
			}
			emit(model.Asset{
				Kind: model.KindAlgorithm, Name: fmt.Sprintf("%s in %s source", r.Algorithm, lang),
				Algorithm: r.Algorithm, Usage: usage, Confidence: model.ConfidenceLow,
				Source: sourceName, Context: lang,
				Props: map[string]string{"rule": r.ID},
				// The matched line is deliberately not recorded: it can hold
				// secrets (keys, tokens) that must never reach a report.
				Locations: []model.Location{{Type: model.LocFile, Path: path, Line: line}},
			})
		}
	}
}
