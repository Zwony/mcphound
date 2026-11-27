package verify_test

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/matrix"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/verify"
)

var owner = map[string]any{"id": "r1", "secret_note": "owner-private"}

const key = "request:r1"

func run(t *testing.T, h fakemcp.Handler, low map[string]bool, withAnon bool, od ...map[string]any) verify.Result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	srv := fakemcp.New(t, []fakemcp.Tool{{Name: "get_request", Handler: h}})
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{srv.URL}), config.Profile{Name: "bob", URL: srv.URL})
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	var anon *mcpclient.Session
	if withAnon {
		anon = s
	}
	cand := matrix.Candidate{Tool: "get_request", Args: map[string]any{"request_id": "r1"},
		ActingProfile: "bob", OwnerProfile: "alice", ResourceType: "request", ResourceID: "r1"}
	res, err := verify.Verify(ctx, map[string]*mcpclient.Session{"bob": s}, anon,
		[]matrix.Candidate{cand}, map[string]map[string]any{key: ownerFor(od)}, low)
	require.NoError(t, err)
	require.Len(t, res, 1)
	return res[0]
}

func TestConsistentMatchConfirmed(t *testing.T) {
	r := run(t, func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: owner}
	}, nil, true)
	assert.Equal(t, "CONFIRMED", r.Status)
	assert.True(t, r.AnonymousAccessible)
	assert.Equal(t, "bob", r.Evidence.Session)
}

func TestGenericSuccessNotConfirmed(t *testing.T) {
	r := run(t, func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: map[string]any{}}
	}, nil, false)
	assert.Equal(t, "ROBUST", r.Status)
	assert.False(t, r.AnonymousAccessible)
}

func TestFlakySuspected(t *testing.T) {
	var n atomic.Int64
	r := run(t, func(context.Context, map[string]any) fakemcp.Result {
		if n.Add(1) == 1 {
			return fakemcp.Result{Text: "ok", Structured: owner}
		}
		return fakemcp.Result{Text: "denied", IsError: true}
	}, nil, false)
	assert.Equal(t, "SUSPECTED", r.Status)
}

func TestLowConfidenceForced(t *testing.T) {
	r := run(t, func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: owner}
	}, map[string]bool{key: true}, false)
	assert.Equal(t, "LOW_CONFIDENCE", r.Status)
}

func TestDeniedRobust(t *testing.T) {
	r := run(t, func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "denied", IsError: true}
	}, nil, false)
	assert.Equal(t, "ROBUST", r.Status)
}

func ownerFor(od []map[string]any) map[string]any {
	if len(od) > 0 {
		return od[0]
	}
	return owner
}

func TestEmptyOwnerAndEmptyResultNotConfirmed(t *testing.T) {
	r := run(t, func(context.Context, map[string]any) fakemcp.Result {
		return fakemcp.Result{Text: "ok", Structured: map[string]any{}}
	}, nil, false, map[string]any{})
	assert.Equal(t, "SUSPECTED", r.Status)
}
