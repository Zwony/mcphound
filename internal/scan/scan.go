// Package scan orchestrates the end-to-end BOLA/IDOR/BFLA scan.
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/Zwony/mcphound/internal/cleanup"
	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/matrix"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/report"
	"github.com/Zwony/mcphound/internal/toolspec"
	"github.com/Zwony/mcphound/internal/verify"
)

// Options configures a scan run.
type Options struct {
	AuthConfig       *config.AuthConfig
	Scope            config.ScopeConfig
	OverlapThreshold float64
	// Confirm gates the one-time discovery write (test resource creation).
	// The CLI bakes --yes semantics into it. A nil Confirm declines.
	Confirm       func(numProfiles int, target string) bool
	ToolOverrides map[string]toolspec.Class
}

// Result is the outcome of a scan.
type Result struct {
	Candidates     []matrix.Candidate
	Findings       []report.Finding
	CleanupDeleted []string
	CleanupFailed  []string
}

// Run executes the scan. Only identity-separation failure and a declined
// discovery-write confirmation abort it; other sub-step failures are skipped.
func Run(ctx context.Context, opts Options) (Result, error) {
	if opts.AuthConfig == nil || len(opts.AuthConfig.Profiles) == 0 {
		return Result{}, errors.New("scan: no auth profiles configured")
	}
	profiles := opts.AuthConfig.Profiles

	// 1. Connect with the run-lifetime ctx (transport may bind background work to it).
	sessions := make(map[string]*mcpclient.Session, len(profiles))
	ordered := make([]*mcpclient.Session, 0, len(profiles))
	defer func() {
		for _, s := range sessions {
			_ = s.Close()
		}
	}()
	for _, p := range profiles {
		s, err := mcpclient.Connect(ctx, opts.Scope, p)
		if err != nil {
			return Result{}, fmt.Errorf("scan: connect profile %q: %w", p.Name, err)
		}
		sessions[p.Name] = s
		ordered = append(ordered, s)
	}

	// 2. Identity separation: abort before any write.
	if err := mcpclient.VerifyIdentitySeparation(ctx, ordered, profiles); err != nil {
		return Result{}, fmt.Errorf("scan: %w", err)
	}

	// 3. Resolved identities (needed by content-field discovery).
	identities := resolveIdentities(ctx, sessions, profiles)

	// 4. Manifest (identity-independent).
	tools, err := toolspec.LoadManifest(ctx, ordered[0], opts.ToolOverrides)
	if err != nil {
		return Result{}, fmt.Errorf("scan: %w", err)
	}

	// 5. Discovery-write gate. Dry-run never writes, so it needs no confirmation.
	hasCreate := false
	for _, t := range tools {
		if t.Class == toolspec.Create {
			hasCreate = true
			break
		}
	}
	doCreate := hasCreate && !opts.Scope.DryRun
	if doCreate {
		target := strings.Join(opts.Scope.AllowedURLs, ", ")
		if opts.Confirm == nil || !opts.Confirm(len(profiles), target) {
			return Result{}, errors.New("scan: aborted by user: discovery write not confirmed")
		}
	}

	// 6. Discovery.
	var pairs []discovery.OwnershipPair
	var cleanupItems []discovery.CleanupItem
	lowConfidence := map[string]bool{}
	if doCreate {
		if p, ci, err := discovery.DiscoverByCreation(ctx, sessions, profiles, tools); err == nil {
			pairs = append(pairs, p...)
			cleanupItems = append(cleanupItems, ci...)
		}
	}
	if p, err := discovery.DiscoverByContentField(ctx, sessions, identities, tools, opts.Scope.OwnerFields); err == nil {
		pairs = append(pairs, p...)
	}
	if p, low, err := discovery.DiscoverByDiff(ctx, sessions, profiles, listTools(tools), opts.OverlapThreshold); err == nil {
		pairs = append(pairs, p...)
		for _, l := range low {
			lowConfidence[l.ResourceType+":"+l.ResourceID] = true
		}
	}
	pairs = dedupe(pairs)

	// 7. BFLA baseline from zero-ID tools. Tools not allowed to run
	// (writes/deletes/creates) are skipped so the baseline never mutates state.
	baseline := map[string]map[string]bool{}
	for _, p := range profiles {
		baseline[p.Name] = map[string]bool{}
	}
	for _, t := range tools {
		if len(t.IDParams) > 0 || !baselineSafe(t.Class, opts.Scope) {
			continue
		}
		for _, p := range profiles {
			res, err := sessions[p.Name].Call(ctx, t.Name, nil)
			baseline[p.Name][t.Name] = err == nil && res != nil && !res.IsError
		}
	}

	// 8. Matrix.
	candidates := matrix.BuildMatrix(pairs, profiles, tools, baseline, opts.Scope.AllowWrite, opts.Scope.AllowDelete)

	// 9. Dry-run stops here.
	if opts.Scope.DryRun {
		return Result{Candidates: candidates}, nil
	}

	// 10. ownerData from real tool-call results made as the owner.
	ownerData := map[string]map[string]any{}
	for _, c := range candidates {
		if c.Kind != "BOLA" {
			continue
		}
		s := sessions[c.OwnerProfile]
		if s == nil {
			continue // external owner: no session, verify will report SUSPECTED
		}
		res, err := s.Call(ctx, c.Tool, c.Args)
		if err != nil || res == nil || res.IsError || res.Structured == nil {
			continue
		}
		ownerData[c.ResourceType+":"+c.ResourceID] = res.Structured
	}

	// 11. v1: no anonymous session (nil).
	// 12. Verify.
	results, verr := verify.Verify(ctx, sessions, nil, candidates, ownerData, lowConfidence)

	// 14. Cleanup always runs, even if verification was interrupted.
	deleted, failed := cleanup.Cleanup(ctx, sessions, cleanupItems)

	out := Result{
		Candidates:     candidates,
		Findings:       report.FromResults(results),
		CleanupDeleted: deleted,
		CleanupFailed:  failed,
	}
	if verr != nil {
		return out, fmt.Errorf("scan: verify: %w", verr)
	}
	return out, nil
}

// listTools keeps list-style read tools (no ID parameter). Diffing ID-keyed
// getters would see identical objects for every profile and wrongly mark the
// resource low-confidence.
func listTools(tools []toolspec.Tool) []toolspec.Tool {
	var out []toolspec.Tool
	for _, t := range tools {
		if t.Class == toolspec.Read && len(t.IDParams) == 0 {
			out = append(out, t)
		}
	}
	return out
}

func baselineSafe(c toolspec.Class, s config.ScopeConfig) bool {
	switch c {
	case toolspec.Create, toolspec.Write:
		return s.AllowWrite
	case toolspec.Delete:
		return s.AllowDelete
	}
	return true
}

func dedupe(in []discovery.OwnershipPair) []discovery.OwnershipPair {
	seen := map[discovery.OwnershipPair]bool{}
	out := make([]discovery.OwnershipPair, 0, len(in))
	for _, p := range in {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

func resolveIdentities(ctx context.Context, sessions map[string]*mcpclient.Session, profiles []config.Profile) map[string]string {
	ids := map[string]string{}
	for _, p := range profiles {
		res, err := sessions[p.Name].Call(ctx, p.IdentityTool, nil)
		if err != nil || res == nil || res.IsError {
			continue
		}
		if v, ok := lookupPath(res.Structured, p.IdentityField); ok {
			ids[p.Name] = v
		}
	}
	return ids
}

func lookupPath(m map[string]any, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		if cur, ok = mm[part]; !ok {
			return "", false
		}
	}
	if cur == nil {
		return "", false
	}
	return fmt.Sprint(cur), true
}
