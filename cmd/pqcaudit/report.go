package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/report"
)

func newReportCmd(stdout io.Writer, policyPath *string) *cobra.Command {
	var format, output string
	cmd := &cobra.Command{
		Use:   "report FINDINGS.json",
		Short: "Render a saved JSON report as HTML (or another format)",
		Long: `Report converts findings saved with --format json into another format,
by default a self-contained HTML page for readers who are not security
specialists. Each finding gets a plain-language explanation, the reason it
matters and a suggested fix. Nothing is scanned or re-evaluated: the findings
are shown as they were recorded.`,
		Example: `  pqcaudit scan --fs /etc --format json -o findings.json
  pqcaudit report findings.json -o report.html`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if !validFormat(format) {
				return &codeError{exitError, fmt.Sprintf("unknown --format %q (want one of %s)", format, strings.Join(report.Formats, ", "))}
			}
			data, err := os.ReadFile(args[0])
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			var r report.Result
			if err := json.Unmarshal(data, &r); err != nil {
				return &codeError{exitError, fmt.Sprintf("%s: not a pqcaudit JSON report: %v", args[0], err)}
			}
			if r.ToolVersion == "" && r.Findings == nil && r.Inventory == nil {
				return &codeError{exitError, fmt.Sprintf("%s: not a pqcaudit JSON report (write one with --format json; to re-evaluate a CBOM use `pqcaudit evaluate`)", args[0])}
			}
			// Rule descriptions are not stored in the JSON; take them from the
			// active policy so the report can explain each finding.
			pol, err := policy.Load(*policyPath)
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			r.Rules = ruleInfos(pol)
			r.Summarize()

			w := stdout
			if output != "" {
				f, err := os.Create(output)
				if err != nil {
					return &codeError{exitError, err.Error()}
				}
				defer f.Close()
				w = f
			}
			if err := report.Write(w, format, r); err != nil {
				return &codeError{exitError, err.Error()}
			}
			return nil
		},
	}
	cmd.Flags().StringVar(&format, "format", "html", "output format: "+strings.Join(report.Formats, ", "))
	cmd.Flags().StringVarP(&output, "output", "o", "", "write the report to this file instead of stdout")
	return cmd
}
