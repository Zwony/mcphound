// Command mcphound is a multi-identity MCP authorization tester.
package main

import (
	"fmt"
	"os"

	"github.com/Zwony/mcphound/internal/cli"
	"github.com/spf13/cobra"
)

func main() {
	root := &cobra.Command{Use: "mcphound", Short: "Multi-identity MCP authorization tester"}
	root.AddCommand(cli.NewScanCommand())
	if err := root.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
