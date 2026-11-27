// Package report turns verification results into findings and renders them.
package report

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/Zwony/mcphound/internal/evidence"
	"github.com/Zwony/mcphound/internal/verify"
)

// Finding is one reportable authorization-test outcome.
type Finding struct {
	ID                  string
	Kind                string
	Severity            string
	Status              string
	Tool                string
	ActingProfile       string
	OwnerProfile        string
	AnonymousAccessible bool
	Evidence            evidence.Evidence
}

func severity(status string) string {
	switch status {
	case "CONFIRMED":
		return "high"
	case "SUSPECTED":
		return "medium"
	default:
		return "info"
	}
}

// FromResults maps verification results to findings with redacted evidence.
func FromResults(results []verify.Result) []Finding {
	out := make([]Finding, 0, len(results))
	for _, r := range results {
		c := r.Candidate
		sum := sha256.Sum256([]byte(c.Tool + ":" + c.ActingProfile + ":" + c.OwnerProfile + ":" + c.ResourceID))
		out = append(out, Finding{
			ID:                  hex.EncodeToString(sum[:])[:12],
			Kind:                c.Kind,
			Severity:            severity(r.Status),
			Status:              r.Status,
			Tool:                c.Tool,
			ActingProfile:       c.ActingProfile,
			OwnerProfile:        c.OwnerProfile,
			AnonymousAccessible: r.AnonymousAccessible,
			Evidence:            evidence.Redact(r.Evidence),
		})
	}
	return out
}

// RenderJSON writes findings as JSON.
func RenderJSON(w io.Writer, f []Finding) error {
	return json.NewEncoder(w).Encode(f)
}

func message(f Finding) string {
	return fmt.Sprintf("%s on tool %s: profile %s accessed resource of profile %s", f.Kind, f.Tool, f.ActingProfile, f.OwnerProfile)
}

// RenderSARIF writes a minimal SARIF 2.1.0 document.
func RenderSARIF(w io.Writer, f []Finding) error {
	levels := map[string]string{"high": "error", "medium": "warning", "info": "note"}
	results := make([]map[string]any, 0, len(f))
	for _, x := range f {
		results = append(results, map[string]any{
			"ruleId":  x.Kind,
			"level":   levels[x.Severity],
			"message": map[string]any{"text": message(x)},
			"locations": []any{map[string]any{"physicalLocation": map[string]any{
				"artifactLocation": map[string]any{"uri": x.Tool}}}},
			"properties": map[string]any{"status": x.Status, "anonymousAccessible": x.AnonymousAccessible, "id": x.ID},
		})
	}
	doc := map[string]any{
		"version": "2.1.0",
		"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
		"runs": []any{map[string]any{
			"tool":    map[string]any{"driver": map[string]any{"name": "mcphound", "rules": []any{}}},
			"results": results,
		}},
	}
	return json.NewEncoder(w).Encode(doc)
}

// RenderMarkdown writes findings as a Markdown table.
func RenderMarkdown(w io.Writer, f []Finding) error {
	var b strings.Builder
	b.WriteString("# mcphound report\n\n| ID | Kind | Severity | Status | Tool | Acting -> Owner | Anonymous |\n|---|---|---|---|---|---|---|\n")
	for _, x := range f {
		fmt.Fprintf(&b, "| %s | %s | %s | %s | %s | %s -> %s | %t |\n", x.ID, x.Kind, x.Severity, x.Status, x.Tool, x.ActingProfile, x.OwnerProfile, x.AnonymousAccessible)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// RenderTerminal writes findings as a simple aligned table.
func RenderTerminal(w io.Writer, f []Finding) {
	fmt.Fprintf(w, "%-12s %-5s %-8s %-14s %-20s %s\n", "ID", "KIND", "SEVERITY", "STATUS", "TOOL", "ACTING->OWNER")
	for _, x := range f {
		fmt.Fprintf(w, "%-12s %-5s %-8s %-14s %-20s %s->%s\n", x.ID, x.Kind, x.Severity, x.Status, x.Tool, x.ActingProfile, x.OwnerProfile)
	}
}
