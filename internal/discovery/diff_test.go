package discovery_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/toolspec"
)

func listTool(ids ...any) fakemcp.Tool {
	recs := []any{}
	for _, id := range ids {
		recs = append(recs, map[string]any{"id": id})
	}
	return fakemcp.Tool{Name: "list_requests", Handler: func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "x", Structured: map[string]any{"requests": recs}}
	}}
}

func diffRun(t *testing.T, a, b []any) ([]discovery.OwnershipPair, []discovery.LowConfidencePair) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s1, p1 := connect(ctx, t, "user1", []fakemcp.Tool{listTool(a...)})
	s2, p2 := connect(ctx, t, "user2", []fakemcp.Tool{listTool(b...)})
	tools, err := toolspec.LoadManifest(ctx, s1, nil)
	require.NoError(t, err)
	pairs, low, err := discovery.DiscoverByDiff(ctx,
		map[string]*mcpclient.Session{"user1": s1, "user2": s2},
		[]config.Profile{p1, p2}, tools, 0.5)
	require.NoError(t, err)
	return pairs, low
}

func TestDiscoverByDiffDisjoint(t *testing.T) {
	pairs, low := diffRun(t, []any{float64(1), float64(2)}, []any{float64(3)})
	assert.ElementsMatch(t, []discovery.OwnershipPair{
		{Profile: "user1", ResourceType: "request", ResourceID: "1"},
		{Profile: "user1", ResourceType: "request", ResourceID: "2"},
		{Profile: "user2", ResourceType: "request", ResourceID: "3"},
	}, pairs)
	assert.Empty(t, low)
}

func TestDiscoverByDiffIdenticalLeaksEverything(t *testing.T) {
	pairs, low := diffRun(t, []any{"r1", "r2"}, []any{"r1", "r2"})
	assert.Empty(t, pairs)
	assert.NotEmpty(t, low)
	for _, l := range low {
		assert.InDelta(t, 1.0, l.OverlapRatio, 1e-9)
	}
}
