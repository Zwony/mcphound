package discovery_test

import (
	"context"
	"fmt"
	"sync/atomic"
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

func connect(ctx context.Context, t *testing.T, name string, tools []fakemcp.Tool) (*mcpclient.Session, config.Profile) {
	t.Helper()
	srv := fakemcp.New(t, tools)
	p := config.Profile{Name: name, URL: srv.URL}
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{srv.URL}), p)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, p
}

func TestDiscoverByCreation(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	var n atomic.Int64
	create := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: map[string]any{"id": n.Add(1)}}
	}}
	del := fakemcp.Tool{Name: "delete_item", Params: []fakemcp.Param{{Name: "item_id", Required: true}},
		Handler: func(context.Context, map[string]any) fakemcp.Result { return fakemcp.Result{Text: "ok"} }}
	sa, pa := connect(ctx, t, "alice", []fakemcp.Tool{create, del})
	sb, pb := connect(ctx, t, "bob", []fakemcp.Tool{create, del})
	tools, err := toolspec.LoadManifest(ctx, sa, nil)
	require.NoError(t, err)

	pairs, cleanup, err := discovery.DiscoverByCreation(ctx,
		map[string]*mcpclient.Session{"alice": sa, "bob": sb}, []config.Profile{pa, pb}, tools)
	require.NoError(t, err)
	require.Len(t, pairs, 2)
	assert.NotEqual(t, pairs[0].ResourceID, pairs[1].ResourceID)
	assert.Equal(t, "item", pairs[0].ResourceType)
	assert.Equal(t, "alice", pairs[0].Profile)
	assert.Equal(t, "bob", pairs[1].Profile)
	require.Len(t, cleanup, 2)
	assert.Equal(t, "delete_item", cleanup[0].Tool)
	assert.EqualValues(t, pairs[0].ResourceID, fmt.Sprint(cleanup[0].Args["item_id"]))
}

func TestDiscoverByCreationSkipsFailure(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	ok := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: map[string]any{"id": 7}}
	}}
	bad := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "no", IsError: true}
	}}
	sa, pa := connect(ctx, t, "alice", []fakemcp.Tool{ok})
	sb, pb := connect(ctx, t, "bob", []fakemcp.Tool{bad})
	tools := []toolspec.Tool{{Name: "create_item", Class: toolspec.Create}}
	pairs, cleanup, err := discovery.DiscoverByCreation(ctx,
		map[string]*mcpclient.Session{"alice": sa, "bob": sb}, []config.Profile{pa, pb}, tools)
	require.NoError(t, err)
	assert.Len(t, pairs, 1)
	require.Len(t, cleanup, 1)
	assert.Equal(t, "", cleanup[0].Tool)
}

func TestCreationLargeIDKeepsRawArg(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	create := fakemcp.Tool{Name: "create_item", Handler: func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: map[string]any{"id": 1234567}}
	}}
	s, p := connect(ctx, t, "alice", []fakemcp.Tool{create})
	tools := []toolspec.Tool{{Name: "create_item", Class: toolspec.Create}}
	pairs, cleanup, err := discovery.DiscoverByCreation(ctx, map[string]*mcpclient.Session{"alice": s}, []config.Profile{p}, tools)
	require.NoError(t, err)
	assert.Equal(t, "1234567", pairs[0].ResourceID)
	assert.Equal(t, float64(1234567), cleanup[0].Args["id"])
}
