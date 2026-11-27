// Package cli implements the mcphound command-line interface.
package cli

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"strings"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/report"
	"github.com/Zwony/mcphound/internal/scan"
	"github.com/spf13/cobra"
)

// NewScanCommand returns the `scan` command wired to scan.Run.
func NewScanCommand() *cobra.Command {
	return NewScanCommandWithRunner(scan.Run)
}

// NewScanCommandWithRunner returns the `scan` command using the given runner.
func NewScanCommandWithRunner(run func(context.Context, scan.Options) (scan.Result, error)) *cobra.Command {
	var (
		authPath     string
		scopeURLs    []string
		allowWrite   bool
		allowDelete  bool
		probeUnknown bool
		yes          bool
		dryRun       bool
		rate         float64
		ownerFields  []string
		overlap      float64
		output       string
	)
	cmd := &cobra.Command{
		Use:           "scan",
		Short:         "Scan an MCP server for BOLA/IDOR/BFLA across identities",
		SilenceUsage:  true,
		SilenceErrors: false,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// Banner goes to stderr so machine-readable stdout stays clean.
			fmt.Fprintln(cmd.ErrOrStderr(), Banner)
			switch output {
			case "terminal", "json", "sarif", "markdown":
			default:
				return fmt.Errorf("invalid --output %q (want terminal|json|sarif|markdown)", output)
			}
			cfg, err := config.LoadAuthConfig(authPath)
			if err != nil {
				return err
			}
			scope := config.DefaultScope(scopeURLs)
			scope.RatePerSecond = rate
			scope.AllowWrite = allowWrite
			scope.AllowDelete = allowDelete
			scope.ProbeUnknown = probeUnknown
			scope.DryRun = dryRun
			scope.Yes = yes
			if len(ownerFields) > 0 {
				scope.OwnerFields = ownerFields
			}
			stderr := cmd.ErrOrStderr()
			confirm := func(int, string) bool { return true }
			if !yes {
				reader := bufio.NewReader(cmd.InOrStdin())
				confirm = func(_ int, msg string) bool {
					fmt.Fprintf(stderr, "%s [y/N]: ", msg)
					line, _ := reader.ReadString('\n')
					switch strings.ToLower(strings.TrimSpace(line)) {
					case "y", "yes":
						return true
					}
					return false
				}
			}
			res, err := run(cmd.Context(), scan.Options{
				AuthConfig:       cfg,
				Scope:            scope,
				OverlapThreshold: overlap,
				Confirm:          confirm,
			})
			if err != nil {
				// Partial results still carry warnings and cleanup state.
				printRunNotes(stderr, res)
				return err
			}
			out := cmd.OutOrStdout()
			switch output {
			case "json":
				err = report.RenderJSON(out, res.Findings)
			case "sarif":
				err = report.RenderSARIF(out, res.Findings)
			case "markdown":
				err = report.RenderMarkdown(out, res.Findings)
			default:
				report.RenderTerminal(out, res.Findings)
			}
			printRunNotes(stderr, res)
			return err
		},
	}
	f := cmd.Flags()
	f.StringVar(&authPath, "auth", "", "path to auth profiles YAML (required)")
	f.StringSliceVar(&scopeURLs, "scope", nil, "comma-separated allowed MCP URLs (required)")
	f.BoolVar(&allowWrite, "allow-write", false, "allow creating test resources")
	f.BoolVar(&allowDelete, "allow-delete", false, "allow deleting test resources")
	f.BoolVar(&probeUnknown, "probe-unknown", false, "probe tools of unknown effect (may have side effects)")
	f.BoolVar(&yes, "yes", false, "skip confirmation prompts")
	f.BoolVar(&dryRun, "dry-run", false, "plan only, do not perform writes")
	f.Float64Var(&rate, "rate", 5, "max requests per second")
	f.StringSliceVar(&ownerFields, "owner-field", nil, "owner field name (repeatable)")
	f.Float64Var(&overlap, "overlap-threshold", 0.5, "content overlap threshold for leak detection")
	f.StringVar(&output, "output", "terminal", "output format: terminal|json|sarif|markdown")
	_ = cmd.MarkFlagRequired("auth")
	_ = cmd.MarkFlagRequired("scope")
	return cmd
}

// printRunNotes writes warnings and the cleanup summary to w.
func printRunNotes(w io.Writer, res scan.Result) {
	for _, msg := range res.Warnings {
		fmt.Fprintf(w, "warning: %s\n", msg)
	}
	if len(res.CleanupDeleted) > 0 || len(res.CleanupFailed) > 0 {
		fmt.Fprintf(w, "cleanup: %d deleted, %d failed\n", len(res.CleanupDeleted), len(res.CleanupFailed))
		for _, f := range res.CleanupFailed {
			fmt.Fprintf(w, "needs manual cleanup: %s\n", f)
		}
	}
}
