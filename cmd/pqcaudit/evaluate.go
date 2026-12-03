package main

import (
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/cloudraftio/pqc-audit/internal/cbom"
	"github.com/cloudraftio/pqc-audit/internal/policy"
)

func newEvaluateCmd(stdout io.Writer, policyPath *string) *cobra.Command {
	var out outputFlags
	cmd := &cobra.Command{
		Use:   "evaluate CBOM.json",
		Short: "Evaluate an existing CycloneDX CBOM against the policy",
		Long: `Evaluate reads a CycloneDX CBOM and reports findings without scanning
anything. CBOMs written by pqcaudit are evaluated exactly as the original scan
was; cryptographic-asset components written by other tools are mapped by
algorithm name on a best-effort basis.`,
		Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			if _, _, err := out.validate(); err != nil {
				return &codeError{exitError, err.Error()}
			}
			pol, err := policy.Load(*policyPath)
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			f, err := os.Open(args[0])
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			defer f.Close()
			assets, err := cbom.Decode(f)
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			return emit(stdout, out, buildResult(pol, assets, nil, []string{"cbom:" + args[0]}), false)
		},
	}
	out.add(cmd)
	return cmd
}

func newPolicyCmd(stdout io.Writer, policyPath *string) *cobra.Command {
	cmd := &cobra.Command{Use: "policy", Short: "Inspect the active policy"}
	var algorithms bool
	list := &cobra.Command{
		Use: "list", Short: "List policy rules (or the algorithm catalog with --algorithms)", Args: cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			pol, err := policy.Load(*policyPath)
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			tw := tabwriter.NewWriter(stdout, 0, 4, 2, ' ', 0)
			if algorithms {
				algs := append([]policy.Algorithm(nil), pol.Algorithms...)
				sort.Slice(algs, func(i, j int) bool { return strings.ToLower(algs[i].Name) < strings.ToLower(algs[j].Name) })
				fmt.Fprintln(tw, "ALGORITHM\tPRIMITIVE\tQUANTUM STATUS\tNIST\tCATEGORY")
				for _, a := range algs {
					cat := "-"
					if a.Category > 0 {
						cat = fmt.Sprint(a.Category)
					}
					fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\n", a.Name, a.Primitive, a.Status, a.NIST, cat)
				}
				return tw.Flush()
			}
			fmt.Fprintf(stdout, "Policy %q, standards verified %s; deprecate after %d, disallow after %d\n\n",
				pol.Profile, pol.Verified, pol.Timeline.DeprecateAfter, pol.Timeline.DisallowAfter)
			fmt.Fprintln(tw, "RULE\tSEVERITY\tCLASS\tTITLE")
			for _, r := range pol.Rules() {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", r.ID, r.Severity, r.Class, r.Title)
			}
			return tw.Flush()
		},
	}
	list.Flags().BoolVar(&algorithms, "algorithms", false, "list the algorithm catalog instead of the rules")

	show := &cobra.Command{
		Use: "show RULE-ID", Short: "Show one rule in full", Args: cobra.ExactArgs(1),
		RunE: func(_ *cobra.Command, args []string) error {
			pol, err := policy.Load(*policyPath)
			if err != nil {
				return &codeError{exitError, err.Error()}
			}
			r, ok := pol.Rule(args[0])
			if !ok {
				return &codeError{exitError, fmt.Sprintf("no rule %q (see `pqcaudit policy list`)", args[0])}
			}
			fmt.Fprintf(stdout, "%s — %s\nSeverity: %s   Class: %s\n\n%s\n\nHow to fix:\n  %s\n", r.ID, r.Title, r.Severity, r.Class,
				strings.TrimSpace(r.Rationale), strings.TrimSpace(r.Remediation.Default))
			ctxs := make([]string, 0, len(r.Remediation.Contexts))
			for c := range r.Remediation.Contexts {
				ctxs = append(ctxs, c)
			}
			sort.Strings(ctxs)
			for _, c := range ctxs {
				fmt.Fprintf(stdout, "  [%s] %s\n", c, strings.TrimSpace(r.Remediation.Contexts[c]))
			}
			fmt.Fprintln(stdout, "\nReferences:")
			for _, ref := range pol.ResolveReferences(r.References) {
				fmt.Fprintln(stdout, "  -", ref)
			}
			return nil
		},
	}
	cmd.AddCommand(list, show)
	return cmd
}
