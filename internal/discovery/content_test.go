package discovery_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/toolspec"
)

func TestDiscoverByContentField(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list := fakemcp.Tool{
		Name:   "list_requests",
		Params: []fakemcp.Param{{Name: "request_id"}},
		Handler: func(context.Context, map[string]any) fakemcp.Result {
			return fakemcp.Result{Text: "x", Structured: map[string]any{"requests": []any{
				map[string]any{"request_id": "r1", "submitted_by": "user1"},
				map[string]any{"request_id": "r2", "submitted_by": "user2"},
				map[string]any{"request_id": "r3", "submitted_by": "admin"},
				map[string]any{"request_id": "r4", "submitted_by": "outsider"},
				map[string]any{"request_id": "r5"},
			}}}
		}}
	s1, _ := connect(ctx, t, "user1", []fakemcp.Tool{list})
	s2, _ := connect(ctx, t, "user2", []fakemcp.Tool{list})
	tools, err := toolspec.LoadManifest(ctx, s1, nil)
	require.NoError(t, err)
	ids := map[string]string{"user1": "user1", "user2": "user2", "admin": "admin"}

	pairs, err := discovery.DiscoverByContentField(ctx,
		map[string]*mcpclient.Session{"user1": s1, "user2": s2}, ids, tools, []string{"submitted_by"})
	require.NoError(t, err)
	assert.ElementsMatch(t, []discovery.OwnershipPair{
		{Profile: "user1", ResourceType: "request", ResourceID: "r1"},
		{Profile: "user2", ResourceType: "request", ResourceID: "r2"},
		{Profile: "admin", ResourceType: "request", ResourceID: "r3"},
		{Profile: "outsider", ResourceType: "request", ResourceID: "r4"},
	}, pairs)
}

func contentRun(t *testing.T, recs []any, ids map[string]string, tools []toolspec.Tool) []discovery.OwnershipPair {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	list := fakemcp.Tool{Name: "list_requests", Handler: func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "x", Structured: map[string]any{"requests": recs}}
	}}
	s, _ := connect(ctx, t, "alice", []fakemcp.Tool{list})
	pairs, err := discovery.DiscoverByContentField(ctx, map[string]*mcpclient.Session{"alice": s}, ids, tools, []string{"submitted_by"})
	require.NoError(t, err)
	return pairs
}

var readTools = []toolspec.Tool{{Name: "list_requests", Class: toolspec.Read}}

func TestContentLargeNumericID(t *testing.T) {
	pairs := contentRun(t, []any{map[string]any{"id": 1234567, "submitted_by": "alice"}}, map[string]string{"alice": "alice"}, readTools)
	require.Len(t, pairs, 1)
	assert.Equal(t, "1234567", pairs[0].ResourceID)
}

func TestContentForeignKeyIgnored(t *testing.T) {
	pairs := contentRun(t, []any{map[string]any{"user_id": "u1", "submitted_by": "u1"}}, map[string]string{"alice": "u1"}, readTools)
	assert.Empty(t, pairs)
}

func TestContentOwnerNormalizedAndScalarOnly(t *testing.T) {
	pairs := contentRun(t, []any{
		map[string]any{"id": "a", "submitted_by": "Alice "},
		map[string]any{"id": "b", "submitted_by": map[string]any{"id": "u1"}},
		map[string]any{"id": "c", "submitted_by": ""},
	}, map[string]string{"alice": "alice"}, readTools)
	assert.Equal(t, []discovery.OwnershipPair{{Profile: "alice", ResourceType: "request", ResourceID: "a"}}, pairs)
}

func TestContentOwnTypeKeyAdmittedForeignKeyNot(t *testing.T) {
	pairs := contentRun(t, []any{
		map[string]any{"request_id": "r1", "submitted_by": "alice"},
		map[string]any{"user_id": "u1", "submitted_by": "alice"},
	}, map[string]string{"alice": "alice"}, readTools)
	assert.Equal(t, []discovery.OwnershipPair{{Profile: "alice", ResourceType: "request", ResourceID: "r1"}}, pairs)
}
