// Command mcphound is a multi-identity MCP authorization tester.
package main

import (
	"fmt"
	"os"

	"github.com/Zwony/mcphound/internal/cli"
	"github.com/spf13/cobra"
)

// version is overridden at build time via -ldflags "-X main.version=...".
var version = "dev"

func main() {
	root := &cobra.Command{
		Use:     "mcphound",
		Short:   "Multi-identity MCP authorization tester",
		Long:    cli.Banner + "\nmcphound scans an MCP server for BOLA/IDOR and BFLA authorization flaws\nby acting as several distinct identities at once.",
		Version: version,
	}
	root.SetVersionTemplate("mcphound {{.Version}}\n")
	root.AddCommand(cli.NewScanCommand())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
