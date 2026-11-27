package scan_test

import (
	"context"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/report"
	"github.com/Zwony/mcphound/internal/scan"
)

type counter struct {
	mu sync.Mutex
	n  map[string]int
}

func newCounter() *counter { return &counter{n: map[string]int{}} }

func (c *counter) hit(tool string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.n[tool]++
}

func (c *counter) get(tool string) int {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.n[tool]
}

var obj = map[string]any{"id": "o1", "submitted_by": "user2", "secret": "visible-data", "balance": 1000}

// server models one identity's view of a shared backend: get_item has no
// ownership check (BOLA); only user2's view lists o1.
func server(t *testing.T, me string, enforce bool, c *counter, extra ...fakemcp.Tool) *fakemcp.Server {
	wrap := func(name string, h fakemcp.Handler) fakemcp.Handler {
		return func(ctx context.Context, a map[string]any) fakemcp.Result { c.hit(name); return h(ctx, a) }
	}
	tools := []fakemcp.Tool{
		{Name: "get_current_user", Handler: wrap("get_current_user", func(context.Context, map[string]any) fakemcp.Result {
			return fakemcp.Result{Text: "u", Structured: map[string]any{"user": map[string]any{"id": me}}}
		})},
		{Name: "list_items", Handler: wrap("list_items", func(context.Context, map[string]any) fakemcp.Result {
			items := []any{}
			if me == "user2" {
				items = append(items, obj)
			}
			return fakemcp.Result{Text: "l", Structured: map[string]any{"items": items}}
		})},
		{Name: "get_item", Params: []fakemcp.Param{{Name: "item_id", Required: true}}, Handler: wrap("get_item", func(context.Context, map[string]any) fakemcp.Result {
			if enforce && me != obj["submitted_by"] {
				return fakemcp.Result{Text: "forbidden", IsError: true}
			}
			return fakemcp.Result{Text: "o", Structured: obj}
		})},
	}
	return fakemcp.New(t, append(tools, extra...))
}

func opts(t *testing.T, c *counter, enforce bool, extra ...fakemcp.Tool) scan.Options {
	s1, s2 := server(t, "user1", enforce, c, extra...), server(t, "user2", enforce, c, extra...)
	return scan.Options{
		AuthConfig: &config.AuthConfig{Profiles: []config.Profile{
			{Name: "alice", URL: s1.URL, IdentityTool: "get_current_user", IdentityField: "user.id"},
			{Name: "bob", URL: s2.URL, IdentityTool: "get_current_user", IdentityField: "user.id"},
		}},
		Scope:            config.DefaultScope([]string{s1.URL, s2.URL}),
		OverlapThreshold: 0.5,
	}
}

func TestEndToEndConfirmedBOLA(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := scan.Run(ctx, opts(t, newCounter(), false))
	require.NoError(t, err)
	assert.NotEmpty(t, res.Candidates)
	var confirmed []report.Finding
	for _, f := range res.Findings {
		if f.Status == "CONFIRMED" {
			confirmed = append(confirmed, f)
		}
	}
	require.GreaterOrEqual(t, len(confirmed), 1)
	f := confirmed[0]
	assert.Equal(t, "get_item", f.Tool)
	assert.Equal(t, "BOLA", f.Kind)
	assert.Equal(t, "alice", f.ActingProfile)
	assert.Equal(t, "bob", f.OwnerProfile)
	assert.NotEqual(t, f.ActingProfile, f.OwnerProfile)
	var victim bool
	for _, c := range res.Candidates {
		if c.Tool == "get_item" && c.OwnerProfile == "bob" && c.ResourceID == "o1" {
			victim = true
		}
	}
	assert.True(t, victim, "candidate must target the real victim resource o1")
}

// Negative control: an ownership-enforcing server must yield no CONFIRMED.
func TestEnforcingServerNoConfirmed(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	res, err := scan.Run(ctx, opts(t, newCounter(), true))
	require.NoError(t, err)
	assert.NotEmpty(t, res.Candidates)
	require.NotEmpty(t, res.Findings)
	for _, f := range res.Findings {
		assert.NotEqual(t, "CONFIRMED", f.Status)
	}
}

func TestDryRunNoVerifyCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := newCounter()
	create := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		c.hit("create_item")
		return fakemcp.Result{Text: "c", Structured: map[string]any{"id": "n1"}}
	}}
	o := opts(t, c, false, create)
	o.Scope.DryRun = true
	o.Scope.AllowWrite = true
	o.Confirm = func(int, string) bool { t.Error("Confirm must not be called in dry-run"); return true }
	res, err := scan.Run(ctx, o)
	require.NoError(t, err)
	assert.NotEmpty(t, res.Candidates)
	assert.Empty(t, res.Findings)
	assert.Equal(t, 0, c.get("create_item"))
	// get_item is only reached by content discovery's no-arg probe (once per
	// profile); verify/ownerData would add many more.
	assert.LessOrEqual(t, c.get("get_item"), 2)
	// no baseline probes: get_current_user is hit only by the identity check
	// (2), content discovery (2) and diff (2) = 6.
	assert.LessOrEqual(t, c.get("get_current_user"), 6)
}

func TestConfirmDeclinedNoCreate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := newCounter()
	create := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		c.hit("create_item")
		return fakemcp.Result{Text: "c", Structured: map[string]any{"id": "n1"}}
	}}
	o := opts(t, c, false, create)
	asked := false
	o.Confirm = func(int, string) bool { asked = true; return false }
	_, err := scan.Run(ctx, o)
	require.Error(t, err)
	assert.True(t, asked)
	assert.Equal(t, 0, c.get("create_item"))
}

// R10 safety net: a resource whose ONLY ownership signal is the diff (no owner
// field anywhere, no creation) must stay LOW_CONFIDENCE when another leaky list
// tool also exposes it. Only creation/content-field resources are lifted.
func TestDiffOnlyResourceStaysLowConfidence(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	mk := func(me string) *fakemcp.Server {
		rec := map[string]any{"id": "o1", "secret": "visible-data"} // no owner field
		list := func(items []any) fakemcp.Handler {
			return func(context.Context, map[string]any) fakemcp.Result {
				return fakemcp.Result{Text: "l", Structured: map[string]any{"items": items}}
			}
		}
		own := []any{}
		if me == "user2" {
			own = append(own, rec)
		}
		return fakemcp.New(t, []fakemcp.Tool{
			{Name: "get_current_user", Handler: func(context.Context, map[string]any) fakemcp.Result {
				return fakemcp.Result{Text: "u", Structured: map[string]any{"user": map[string]any{"id": me}}}
			}},
			{Name: "list_items", Handler: list(own)},          // disjoint: diff yields a pair
			{Name: "search_items", Handler: list([]any{rec})}, // leaky: diff flags low-confidence
			{Name: "get_item", Params: []fakemcp.Param{{Name: "item_id", Required: true}}, Handler: func(context.Context, map[string]any) fakemcp.Result {
				return fakemcp.Result{Text: "o", Structured: rec}
			}},
		})
	}
	s1, s2 := mk("user1"), mk("user2")
	res, err := scan.Run(ctx, scan.Options{
		AuthConfig: &config.AuthConfig{Profiles: []config.Profile{
			{Name: "alice", URL: s1.URL, IdentityTool: "get_current_user", IdentityField: "user.id"},
			{Name: "bob", URL: s2.URL, IdentityTool: "get_current_user", IdentityField: "user.id"},
		}},
		Scope:            config.DefaultScope([]string{s1.URL, s2.URL}),
		OverlapThreshold: 0.5,
	})
	require.NoError(t, err)
	require.NotEmpty(t, res.Findings)
	var low bool
	for _, f := range res.Findings {
		assert.NotEqual(t, "CONFIRMED", f.Status, "diff-only resource must not be confirmed: %+v", f)
		if f.Status == "LOW_CONFIDENCE" {
			low = true
		}
	}
	assert.True(t, low, "expected LOW_CONFIDENCE finding: %+v", res.Findings)
}

// Unknown-effect zero-ID tools must not be invoked unless --probe-unknown is set.
func TestUnknownToolNotProbedByDefault(t *testing.T) {
	for _, probe := range []bool{false, true} {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		c := newCounter()
		admin := fakemcp.Tool{Name: "admin_operation", Handler: func(context.Context, map[string]any) fakemcp.Result {
			c.hit("admin_operation")
			return fakemcp.Result{Text: "ok", Structured: map[string]any{"ok": true}}
		}}
		o := opts(t, c, false, admin)
		o.Scope.ProbeUnknown = probe
		_, err := scan.Run(ctx, o)
		cancel()
		require.NoError(t, err)
		if probe {
			assert.Greater(t, c.get("admin_operation"), 0)
		} else {
			assert.Equal(t, 0, c.get("admin_operation"))
		}
	}
}
