package main

import (
	"fmt"
	"io"
	"net"
	"os"
	"strings"

	"github.com/spf13/cobra"

	"github.com/cloudraftio/pqc-audit/internal/cbom"
	"github.com/cloudraftio/pqc-audit/internal/model"
	"github.com/cloudraftio/pqc-audit/internal/policy"
	"github.com/cloudraftio/pqc-audit/internal/scanner"
	fsscan "github.com/cloudraftio/pqc-audit/internal/scanner/fs"
	k8sscan "github.com/cloudraftio/pqc-audit/internal/scanner/k8s"
	"github.com/cloudraftio/pqc-audit/internal/scanner/source"
	"github.com/cloudraftio/pqc-audit/internal/scanner/tlsprobe"
)

func writeCBOM(path string, pol *policy.Policy, assets []model.Asset, targets []string) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	meta := cbom.Meta{ToolVersion: version, Targets: targets, Classify: func(a model.Asset) (string, string, int) {
		c := pol.Classify(a)
		return c.Status, c.NIST, c.Category
	}}
	if err := cbom.Encode(f, assets, meta); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func newScanCmd(stdout, stderr io.Writer, policyPath *string) *cobra.Command {
	var (
		fsPaths, srcPaths, tlsAddrs, excludes []string
		k8s                                   bool
		kube                                  k8sscan.Options
		cbomPath                              string
		out                                   outputFlags
	)
	cmd := &cobra.Command{
		Use:   "scan",
		Short: "Scan one or more targets, write a CBOM and report findings",
		Example: `  pqcaudit scan --fs /etc --fs /opt/app
  pqcaudit scan --source . --format sarif -o pqc.sarif --fail-on high
  pqcaudit scan --tls example.com:443 --tls internal.example:8443
  pqcaudit scan --k8s --namespace payments --format markdown -o report.md`,
		Args: cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if _, _, err := out.validate(); err != nil {
				return &codeError{exitError, err.Error()}
			}
			pol, err := policy.Load(*policyPath)
			if err != nil {
				return &codeError{exitError, err.Error()}
			}

			var scanners []scanner.Scanner
			var targets []string
			var gaps []model.Gap
			failed := false
			for _, p := range fsPaths {
				scanners = append(scanners, fsscan.New(p, excludes))
			}
			for _, p := range srcPaths {
				scanners = append(scanners, source.New(p, excludes))
			}
			for _, a := range tlsAddrs {
				if host, _, _ := net.SplitHostPort(tlsprobe.NormalizeAddr(a)); strings.TrimSpace(a) == "" || host == "" {
					return &codeError{exitError, fmt.Sprintf("--tls %q: give a host or host:port", a)}
				}
				scanners = append(scanners, tlsprobe.New(a))
			}
			if k8s {
				s, err := k8sscan.New(kube)
				if err != nil {
					failed = true
					targets = append(targets, "k8s")
					gaps = append(gaps, model.Gap{Target: "k8s", Message: "scan failed: " + err.Error()})
				} else {
					scanners = append(scanners, s)
				}
			}
			if len(scanners) == 0 && !k8s {
				return &codeError{exitError, "nothing to scan: give at least one of --fs, --source, --tls or --k8s"}
			}
			for _, s := range scanners {
				targets = append(targets, s.Name())
			}

			inv, scanGaps, scanFailed := scanner.Run(cmd.Context(), scanners)
			gaps = append(gaps, scanGaps...)
			failed = failed || scanFailed
			assets := inv.Assets()

			if cbomPath != "" {
				if err := writeCBOM(cbomPath, pol, assets, targets); err != nil {
					return &codeError{exitError, "write CBOM: " + err.Error()}
				}
				fmt.Fprintf(stderr, "CBOM written to %s (%d assets)\n", cbomPath, len(assets))
			}
			return emit(stdout, out, buildResult(pol, assets, gaps, targets), failed)
		},
	}
	f := cmd.Flags()
	f.StringArrayVar(&fsPaths, "fs", nil, "filesystem path to scan for certificates, keys and crypto configuration (repeatable)")
	f.StringArrayVar(&srcPaths, "source", nil, "source tree to scan for crypto API use and dependencies (repeatable)")
	f.StringArrayVar(&tlsAddrs, "tls", nil, "host:port of a TLS endpoint to probe (repeatable)")
	f.BoolVar(&k8s, "k8s", false, "scan the Kubernetes cluster of the current context (or in-cluster)")
	f.StringVar(&kube.Kubeconfig, "kubeconfig", "", "path to a kubeconfig file (default: standard lookup)")
	f.StringVar(&kube.Context, "context", "", "kubeconfig context to use")
	f.StringVarP(&kube.Namespace, "namespace", "n", "", "limit the Kubernetes scan to one namespace (default: all)")
	f.StringArrayVar(&excludes, "exclude", nil, "glob of paths to skip in --fs and --source scans (repeatable)")
	f.StringVar(&cbomPath, "cbom", "pqcaudit-cbom.json", `where to write the CycloneDX CBOM ("" to skip)`)
	out.add(cmd)
	return cmd
}
