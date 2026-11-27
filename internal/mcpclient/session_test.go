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

func tools(loginErr bool) []fakemcp.Tool {
	return []fakemcp.Tool{
		{Name: "login", Handler: func(ctx context.Context, a map[string]any) fakemcp.Result {
			return fakemcp.Result{Text: "ok", IsError: loginErr}
		}},
		{Name: "echo", Handler: func(ctx context.Context, a map[string]any) fakemcp.Result {
			return fakemcp.Result{Text: "echo:" + a["msg"].(string), Structured: map[string]any{"msg": a["msg"]}}
		}},
	}
}

func TestConnectLoginAndCall(t *testing.T) {
	srv := fakemcp.New(t, tools(false))
	scope := config.DefaultScope([]string{srv.URL})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := mcpclient.Connect(ctx, scope, config.Profile{Name: "alice", URL: srv.URL, LoginTool: "login", LoginArgs: map[string]any{"u": "a"}})
	require.NoError(t, err)
	defer s.Close()
	assert.Equal(t, "alice", s.Identity())
	res, err := s.Call(ctx, "echo", map[string]any{"msg": "hi"})
	require.NoError(t, err)
	assert.False(t, res.IsError)
	assert.Contains(t, res.Text, "hi")
	assert.Equal(t, "hi", res.Structured["msg"])
}

func TestConnectOutOfScope(t *testing.T) {
	srv := fakemcp.New(t, tools(false))
	_, err := mcpclient.Connect(context.Background(), config.DefaultScope([]string{"http://other/mcp"}), config.Profile{Name: "a", URL: srv.URL})
	assert.ErrorIs(t, err, mcpclient.ErrOutOfScope)
}

func TestConnectUnreachable(t *testing.T) {
	u := "http://127.0.0.1:1/mcp"
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{u}), config.Profile{Name: "a", URL: u})
	assert.Error(t, err)
	assert.Nil(t, s)
}

func TestConnectLoginFailure(t *testing.T) {
	srv := fakemcp.New(t, tools(true))
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	s, err := mcpclient.Connect(ctx, config.DefaultScope([]string{srv.URL}), config.Profile{Name: "a", URL: srv.URL, LoginTool: "login"})
	assert.Error(t, err)
	assert.Nil(t, s)
}
