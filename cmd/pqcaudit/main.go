// Command pqcaudit inventories cryptography and audits it against NIST
// post-quantum guidance.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"github.com/spf13/cobra"

	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/report"
)

// version is set at build time with -ldflags "-X main.version=...".
var version = "0.1.0-dev"

// Exit codes.
const (
	exitOK       = 0
	exitFindings = 1
	exitError    = 2
)

// codeError carries an exit code out of a command without printing usage.
type codeError struct {
	code int
	msg  string
}

func (e *codeError) Error() string { return e.msg }

// outputFlags are shared by scan and evaluate.
type outputFlags struct {
	format string
	output string
	failOn string
}

func (o *outputFlags) add(cmd *cobra.Command) {
	cmd.Flags().StringVar(&o.format, "format", "table", "findings format: "+strings.Join(report.Formats, ", "))
	cmd.Flags().StringVarP(&o.output, "output", "o", "", "write findings to this file instead of stdout")
	cmd.Flags().StringVar(&o.failOn, "fail-on", "none", "exit 1 when a finding is at or above this severity: critical, high, medium, low, none")
}

func (o *outputFlags) validate() (threshold model.Severity, enabled bool, err error) {
	if !validFormat(o.format) {
		return 0, false, fmt.Errorf("unknown --format %q (want one of %s)", o.format, strings.Join(report.Formats, ", "))
	}
	if strings.EqualFold(o.failOn, "none") {
		return 0, false, nil
	}
	sev, err := model.ParseSeverity(o.failOn)
	if err != nil || sev == model.Info {
		return 0, false, fmt.Errorf("unknown --fail-on %q (want critical, high, medium, low or none)", o.failOn)
	}
	return sev, true, nil
}

// buildResult evaluates the assets and assembles the report input.
func buildResult(pol *policy.Policy, assets []model.Asset, gaps []model.Gap, targets []string) report.Result {
	r := report.Result{
		ToolVersion: version, Generated: time.Now().UTC(), Targets: targets,
		Policy: report.PolicyInfo{
			Profile: pol.Profile, Verified: pol.Verified,
			DeprecateAfter: pol.Timeline.DeprecateAfter, DisallowAfter: pol.Timeline.DisallowAfter,
		},
		Findings: pol.Evaluate(assets),
		Gaps:     gaps,
	}
	for _, a := range assets {
		c := pol.Classify(a)
		r.Inventory = append(r.Inventory, report.InventoryItem{Asset: a, QuantumStatus: c.Status, NISTStatus: c.NIST})
	}
	r.Rules = ruleInfos(pol)
	r.Summarize()
	return r
}

// ruleInfos describes the policy's rules for the reporters.
func ruleInfos(pol *policy.Policy) []report.RuleInfo {
	var out []report.RuleInfo
	for _, ru := range pol.Rules() {
		out = append(out, report.RuleInfo{
			ID: ru.ID, Title: ru.Title, Summary: strings.TrimSpace(ru.Summary), Severity: ru.Severity,
			Rationale: strings.TrimSpace(ru.Rationale), Help: strings.TrimSpace(ru.Remediation.Default),
		})
	}
	return out
}

func validFormat(f string) bool {
	for _, known := range report.Formats {
		if f == known {
			return true
		}
	}
	return false
}

// emit writes the report and decides the exit code.
func emit(stdout io.Writer, o outputFlags, r report.Result, scanFailed bool) error {
	threshold, enabled, err := o.validate()
	if err != nil {
		return &codeError{exitError, err.Error()}
	}
	w := stdout
	if o.output != "" {
		f, err := os.Create(o.output)
		if err != nil {
			return &codeError{exitError, err.Error()}
		}
		defer f.Close()
		w = f
	}
	if err := report.Write(w, o.format, r); err != nil {
		return &codeError{exitError, err.Error()}
	}
	if max, any := r.MaxSeverity(); enabled && any && max >= threshold {
		return &codeError{exitFindings, fmt.Sprintf("findings at or above %s severity", threshold)}
	}
	if scanFailed {
		return &codeError{exitError, "one or more targets could not be scanned; see the \"Not scanned\" section"}
	}
	return nil
}

func newRoot(stdout, stderr io.Writer) *cobra.Command {
	var policyPath string
	root := &cobra.Command{
		Use:   "pqcaudit",
		Short: "Inventory cryptography and audit it against NIST post-quantum guidance",
		Long: `pqcaudit finds the cryptography in use on a filesystem, in source code, on TLS
endpoints and in a Kubernetes cluster, writes it as a CycloneDX cryptographic
bill of materials (CBOM), and reports what is quantum-vulnerable or out of
line with NIST guidance, with instructions for fixing it.

It is read-only and reports only what it scanned.`,
		SilenceUsage:  true,
		SilenceErrors: true,
	}
	root.SetOut(stdout)
	root.SetErr(stderr)
	root.PersistentFlags().StringVar(&policyPath, "policy", "", "YAML overlay merged over the built-in policy")
	root.AddCommand(newScanCmd(stdout, stderr, &policyPath), newEvaluateCmd(stdout, &policyPath), newPolicyCmd(stdout, &policyPath), newReportCmd(stdout, &policyPath))
	root.AddCommand(&cobra.Command{
		Use: "version", Short: "Print the version", Args: cobra.NoArgs,
		Run: func(*cobra.Command, []string) { fmt.Fprintln(stdout, "pqcaudit", version) },
	})
	return root
}

// run executes the CLI and returns the process exit code.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	root := newRoot(stdout, stderr)
	root.SetArgs(args)
	err := root.ExecuteContext(ctx)
	if err == nil {
		return exitOK
	}
	var ce *codeError
	if errors.As(err, &ce) {
		if ce.code == exitError {
			fmt.Fprintln(stderr, "pqcaudit:", ce.msg)
		}
		return ce.code
	}
	fmt.Fprintln(stderr, "pqcaudit:", err)
	return exitError
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	code := run(ctx, os.Args[1:], os.Stdout, os.Stderr)
	stop()
	os.Exit(code)
}
