// Package scan orchestrates the end-to-end BOLA/IDOR/BFLA scan.
package scan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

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
	Warnings       []string // non-fatal discovery errors
}

// Run executes the scan. Only identity-separation failure and a declined
// discovery-write confirmation abort it; other sub-step failures are skipped.
func Run(ctx context.Context, opts Options) (res Result, runErr error) {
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
	// Cleanup always runs (even if the main ctx died) on a cancellation-proof ctx.
	defer func() {
		if len(cleanupItems) == 0 {
			return
		}
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Second)
		defer cancel()
		res.CleanupDeleted, res.CleanupFailed = cleanup.Cleanup(cctx, sessions, cleanupItems)
	}()
	var discErrs []error
	confident := map[string]bool{} // ownership established by creation/content-field
	if doCreate {
		p, ci, err := discovery.DiscoverByCreation(ctx, sessions, profiles, tools)
		cleanupItems = append(cleanupItems, ci...) // keep even on error
		pairs = append(pairs, p...)
		for _, pr := range p {
			confident[pr.ResourceType+":"+pr.ResourceID] = true
		}
		if err != nil {
			discErrs = append(discErrs, err)
		}
	}
	if p, err := discovery.DiscoverByContentField(ctx, sessions, identities, tools, opts.Scope.OwnerFields); err == nil {
		pairs = append(pairs, p...)
		for _, pr := range p {
			confident[pr.ResourceType+":"+pr.ResourceID] = true
		}
	} else {
		discErrs = append(discErrs, err)
	}
	if p, low, err := discovery.DiscoverByDiff(ctx, sessions, profiles, listTools(tools), opts.OverlapThreshold); err == nil {
		pairs = append(pairs, p...)
		for _, l := range low {
			lowConfidence[l.ResourceType+":"+l.ResourceID] = true
		}
	} else {
		discErrs = append(discErrs, err)
	}
	for k := range confident {
		delete(lowConfidence, k) // diff must not downgrade independently established ownership
	}
	if err := ctx.Err(); err != nil {
		return res, fmt.Errorf("scan: interrupted during discovery: %w", err)
	}
	if len(discErrs) > 0 {
		res.Warnings = append(res.Warnings, errors.Join(discErrs...).Error())
	}
	pairs = dedupe(pairs)

	// 7. BFLA baseline: Read/Unknown zero-ID tools only, never under dry-run.
	baseline := map[string]map[string]bool{}
	for _, p := range profiles {
		baseline[p.Name] = map[string]bool{}
	}
	if !opts.Scope.DryRun {
		for _, t := range tools {
			if len(t.IDParams) > 0 || !baselineSafe(t.Class) {
				continue
			}
			for _, p := range profiles {
				r, err := sessions[p.Name].Call(ctx, t.Name, nil)
				baseline[p.Name][t.Name] = err == nil && r != nil && !r.IsError
			}
		}
	}

	// 8. Matrix.
	candidates := matrix.BuildMatrix(pairs, profiles, tools, baseline, opts.Scope.AllowWrite, opts.Scope.AllowDelete)
	res.Candidates = candidates

	// 9. Dry-run stops here.
	if opts.Scope.DryRun {
		return res, nil
	}

	// 10. ownerData from real owner-side reads. Only Read-class tools are
	// pre-read; mutating tools are never executed as the owner (key absent,
	// so Verify reports SUSPECTED).
	classOf := map[string]toolspec.Class{}
	for _, t := range tools {
		classOf[t.Name] = t.Class
	}
	ownerData := map[string]map[string]any{}
	for _, c := range candidates {
		if c.Kind != "BOLA" || classOf[c.Tool] != toolspec.Read {
			continue
		}
		s := sessions[c.OwnerProfile]
		if s == nil {
			continue // external owner: no session
		}
		r, err := s.Call(ctx, c.Tool, c.Args)
		if err != nil || r == nil || r.IsError || r.Structured == nil {
			continue
		}
		ownerData[c.ResourceType+":"+c.ResourceID] = r.Structured
	}

	// 11. v1: no anonymous session (nil).
	// 12. Verify; FromResults redacts evidence (not redacted again here).
	results, verr := verify.Verify(ctx, sessions, nil, candidates, ownerData, lowConfidence)
	res.Findings = report.FromResults(results)
	if verr != nil {
		runErr = fmt.Errorf("scan: verify: %w", verr)
	}
	return res, runErr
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

// baselineSafe: only non-mutating classes may be probed in the baseline.
func baselineSafe(c toolspec.Class) bool {
	return c == toolspec.Read || c == toolspec.Unknown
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
