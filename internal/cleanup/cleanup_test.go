package cleanup_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/cleanup"
	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/mcpclient"
)

func TestCleanup(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	del := fakemcp.Tool{Name: "delete_item", Params: []fakemcp.Param{{Name: "item_id", Required: true}},
		Handler: func(_ context.Context, args map[string]any) fakemcp.Result {
			if args["item_id"] == "bad" {
				return fakemcp.Result{Text: "denied", IsError: true}
			}
			return fakemcp.Result{Text: "ok"}
		}}
	srv := fakemcp.New(t, []fakemcp.Tool{del})
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{srv.URL}), config.Profile{Name: "alice", URL: srv.URL})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })

	items := []discovery.CleanupItem{
		{Profile: "alice", Tool: "delete_item", Args: map[string]any{"item_id": "good"}},
		{Profile: "alice", Tool: "delete_item", Args: map[string]any{"item_id": "bad"}},
		{Profile: "alice", Tool: "", Args: map[string]any{"item_id": "x"}},
		{Profile: "ghost", Tool: "delete_item", Args: map[string]any{"item_id": "y"}},
	}
	deleted, failed := cleanup.Cleanup(ctx, map[string]*mcpclient.Session{"alice": s}, items)
	assert.Equal(t, []string{"alice: delete_item map[item_id:good]"}, deleted)
	assert.Len(t, failed, 3)
	assert.Equal(t, "alice: delete_item map[item_id:bad]", failed[0])
}
