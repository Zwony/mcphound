package toolspec_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/toolspec"
)

func TestClassify_ByNamePrefix(t *testing.T) {
	assert.Equal(t, toolspec.Create, toolspec.Classify("create_basket"))
	assert.Equal(t, toolspec.Read, toolspec.Classify("get_role_request"))
	assert.Equal(t, toolspec.Write, toolspec.Classify("apply_role_change"))
	assert.Equal(t, toolspec.Delete, toolspec.Classify("delete_item"))
	assert.Equal(t, toolspec.Unknown, toolspec.Classify("frobnicate"))
	assert.Equal(t, toolspec.Read, toolspec.Classify("getRoleRequest"))
	assert.Equal(t, toolspec.Unknown, toolspec.Classify("address_book"))
	assert.Equal(t, toolspec.Unknown, toolspec.Classify(""))
}

func noop(context.Context, map[string]any) fakemcp.Result { return fakemcp.Result{Text: "ok"} }

func TestLoadManifest(t *testing.T) {
	srv := fakemcp.New(t, []fakemcp.Tool{
		{Name: "get_role_request", Description: "fetch", Params: []fakemcp.Param{{Name: "request_id", Required: true}, {Name: "verbose", Type: "boolean"}}, Handler: noop},
		{Name: "delete_item", Params: []fakemcp.Param{{Name: "id"}, {Name: "ownerId"}}, Handler: noop},
		{Name: "list_things", Params: []fakemcp.Param{{Name: "query"}, {Name: "limit", Type: "number"}}, Handler: noop},
		{Name: "bare", Handler: noop},
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{srv.URL}), config.Profile{Name: "a", URL: srv.URL})
	require.NoError(t, err)
	defer s.Close()

	got, err := toolspec.LoadManifest(ctx, s, map[string]toolspec.Class{"bare": toolspec.Write, "list_things": toolspec.Delete})
	require.NoError(t, err)
	by := map[string]toolspec.Tool{}
	for _, tl := range got {
		by[tl.Name] = tl
	}
	require.Len(t, by, 4)

	g := by["get_role_request"]
	assert.Equal(t, toolspec.Read, g.Class)
	assert.Equal(t, "fetch", g.Description)
	assert.Equal(t, []string{"request_id"}, g.IDParams)
	assert.NotEmpty(t, g.InputSchema)

	assert.Equal(t, toolspec.Delete, by["delete_item"].Class)
	assert.Equal(t, []string{"id", "ownerId"}, by["delete_item"].IDParams)

	// no id-like property: nil IDParams, override wins
	assert.Nil(t, by["list_things"].IDParams)
	assert.Equal(t, toolspec.Delete, by["list_things"].Class)
	assert.Nil(t, by["bare"].IDParams)
	assert.Equal(t, toolspec.Write, by["bare"].Class)
}
