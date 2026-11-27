package mcpclient_test

import (
	"context"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/fakemcp"
	"github.com/Zwony/mcphound/internal/mcpclient"
)

func identSession(t *testing.T, ctx context.Context, name string, res fakemcp.Result) (*mcpclient.Session, config.Profile) {
	t.Helper()
	srv := fakemcp.New(t, []fakemcp.Tool{{Name: "get_current_user", Handler: func(context.Context, map[string]any) fakemcp.Result { return res }}})
	p := config.Profile{Name: name, URL: srv.URL, IdentityTool: "get_current_user", IdentityField: "user.id"}
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{srv.URL}), p)
	require.NoError(t, err)
	t.Cleanup(func() { _ = s.Close() })
	return s, p
}

func user(id string) fakemcp.Result {
	return fakemcp.Result{Text: "u", Structured: map[string]any{"user": map[string]any{"id": id}}}
}

func run(t *testing.T, rs ...fakemcp.Result) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	names := []string{"alice", "bob", "carol"}
	var ss []*mcpclient.Session
	var ps []config.Profile
	for i, r := range rs {
		s, p := identSession(t, ctx, names[i], r)
		ss, ps = append(ss, s), append(ps, p)
	}
	_, err := mcpclient.VerifyIdentitySeparation(ctx, ss, ps)
	return err
}

func TestIdentityDistinct(t *testing.T) {
	assert.NoError(t, run(t, user("1"), user("2")))
}

func TestIdentitySame(t *testing.T) {
	err := run(t, user("1"), user("1"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "alice")
	assert.Contains(t, err.Error(), "bob")
}

func TestIdentityToolError(t *testing.T) {
	err := run(t, user("1"), fakemcp.Result{Text: "boom", IsError: true})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "bob")
}

func TestIdentityMissingField(t *testing.T) {
	err := run(t, fakemcp.Result{Text: "x", Structured: map[string]any{"other": 1}}, user("2"))
	require.Error(t, err)
	assert.Contains(t, err.Error(), "alice")
}

func TestIdentityReturnsMap(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s1, p1 := identSession(t, ctx, "alice", user("1"))
	s2, p2 := identSession(t, ctx, "bob", user("2"))
	ids, err := mcpclient.VerifyIdentitySeparation(ctx, []*mcpclient.Session{s1, s2}, []config.Profile{p1, p2})
	require.NoError(t, err)
	assert.Equal(t, map[string]string{"alice": "1", "bob": "2"}, ids)
}
