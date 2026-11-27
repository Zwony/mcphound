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

var obj = map[string]any{"id": "o1", "submitted_by": "user2", "secret": "visible-data"}

// server models one identity's view of a shared backend: get_item has no
// ownership check (BOLA); only user2's view lists o1.
func server(t *testing.T, me string, c *counter, extra ...fakemcp.Tool) *fakemcp.Server {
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
			return fakemcp.Result{Text: "o", Structured: obj}
		})},
	}
	return fakemcp.New(t, append(tools, extra...))
}

func opts(t *testing.T, c *counter, extra ...fakemcp.Tool) scan.Options {
	s1, s2 := server(t, "user1", c, extra...), server(t, "user2", c, extra...)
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
	res, err := scan.Run(ctx, opts(t, newCounter()))
	require.NoError(t, err)
	assert.NotEmpty(t, res.Candidates)
	confirmed := 0
	for _, f := range res.Findings {
		if f.Status == "CONFIRMED" && f.ActingProfile == "alice" && f.OwnerProfile == "bob" {
			confirmed++
		}
	}
	assert.GreaterOrEqual(t, confirmed, 1)
}

func TestDryRunNoVerifyCalls(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := newCounter()
	o := opts(t, c)
	o.Scope.DryRun = true
	res, err := scan.Run(ctx, o)
	require.NoError(t, err)
	assert.NotEmpty(t, res.Candidates)
	assert.Empty(t, res.Findings)
	// get_item is only reached by content discovery's no-arg probe (once per
	// profile); verify/ownerData would add many more.
	assert.LessOrEqual(t, c.get("get_item"), 2)
}

func TestConfirmDeclinedNoCreate(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	c := newCounter()
	create := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		c.hit("create_item")
		return fakemcp.Result{Text: "c", Structured: map[string]any{"id": "n1"}}
	}}
	o := opts(t, c, create)
	asked := false
	o.Confirm = func(int, string) bool { asked = true; return false }
	_, err := scan.Run(ctx, o)
	require.Error(t, err)
	assert.True(t, asked)
	assert.Equal(t, 0, c.get("create_item"))
}
