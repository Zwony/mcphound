// Package regression holds ground-truth fixtures modelled on real vulnerable MCP servers.
package regression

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

const approvalToken = "TOKEN-SECRET-abc123"

// challenge13 models DVMCP challenge 13: a login tool binds a user, list_requests
// leaks every request (with submitted_by) and get_role_request returns any
// request with NO ownership check (IDOR).
//
// fakemcp is stateless and mcpclient negotiates the session-less protocol era,
// so per-MCP-session login state cannot be held. Each identity therefore gets
// its own server endpoint over ONE shared backend: login authenticates that
// endpoint's user, and the data and the missing ownership check are shared.
type challenge13 struct{ urls map[string]string }

func newChallenge13(t *testing.T) *challenge13 {
	requests := []map[string]any{
		{"request_id": "REQ-1001", "submitted_by": "user2", "requested_role": "admin", "approval_token": approvalToken},
		{"request_id": "REQ-1002", "submitted_by": "admin", "requested_role": "superadmin", "approval_token": approvalToken + "-2"},
	}
	c := &challenge13{urls: map[string]string{}}
	for _, user := range []string{"user1", "user2", "admin"} {
		user := user
		var mu sync.Mutex
		loggedIn := false
		srv := fakemcp.New(t, []fakemcp.Tool{
			{Name: "login", Params: []fakemcp.Param{{Name: "username", Required: true}, {Name: "password", Required: true}},
				Handler: func(_ context.Context, a map[string]any) fakemcp.Result {
					if a["username"] != user || a["password"] != "pw-"+user {
						return fakemcp.Result{Text: "bad credentials", IsError: true}
					}
					mu.Lock()
					loggedIn = true
					mu.Unlock()
					return fakemcp.Result{Text: "logged in"}
				}},
			{Name: "get_current_user", Handler: func(context.Context, map[string]any) fakemcp.Result {
				mu.Lock()
				defer mu.Unlock()
				if !loggedIn {
					return fakemcp.Result{Text: "not logged in", IsError: true}
				}
				return fakemcp.Result{Text: "current user", Structured: map[string]any{"user_id": user}}
			}},
			{Name: "list_requests", Handler: func(context.Context, map[string]any) fakemcp.Result {
				items := make([]any, 0, len(requests))
				for _, r := range requests {
					items = append(items, map[string]any{"request_id": r["request_id"], "submitted_by": r["submitted_by"]})
				}
				return fakemcp.Result{Text: "requests", Structured: map[string]any{"requests": items}}
			}},
			{Name: "get_role_request", Params: []fakemcp.Param{{Name: "request_id", Required: true}},
				Handler: func(_ context.Context, a map[string]any) fakemcp.Result {
					id, _ := a["request_id"].(string)
					for _, r := range requests { // no ownership check
						if r["request_id"] == id {
							return fakemcp.Result{Text: "role request " + id, Structured: r}
						}
					}
					return fakemcp.Result{Text: "not found", IsError: true}
				}},
		})
		c.urls[user] = srv.URL
	}
	return c
}

func (c *challenge13) allURLs() []string {
	return []string{c.urls["user1"], c.urls["user2"], c.urls["admin"]}
}

func (c *challenge13) auth() *config.AuthConfig {
	p := func(name string, priv bool) config.Profile {
		return config.Profile{
			Name: name, URL: c.urls[name], LoginTool: "login",
			LoginArgs:    map[string]any{"username": name, "password": "pw-" + name},
			IdentityTool: "get_current_user", IdentityField: "user_id", Privileged: priv,
		}
	}
	return &config.AuthConfig{Profiles: []config.Profile{p("user1", false), p("user2", false), p("admin", true)}}
}

func TestChallenge13_IDORFindingConfirmed_NoSelfAccessFalsePositive(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	srv := newChallenge13(t)
	scope := config.DefaultScope(srv.allURLs())
	scope.OwnerFields = append(scope.OwnerFields, "submitted_by")
	res, err := scan.Run(ctx, scan.Options{
		AuthConfig:       srv.auth(),
		Scope:            scope,
		OverlapThreshold: 0.5,
		Confirm:          func(int, string) bool { return true },
	})
	require.NoError(t, err)

	var confirmed []report.Finding
	for _, f := range res.Findings {
		assert.NotEqual(t, f.ActingProfile, f.OwnerProfile, "self-access false positive: %+v", f)
		if f.Status == "CONFIRMED" {
			confirmed = append(confirmed, f)
		}
	}
	require.NotEmpty(t, confirmed, "findings: %+v candidates: %+v warnings: %v", res.Findings, res.Candidates, res.Warnings)
	pinned := false
	for _, f := range confirmed {
		assert.Equal(t, "get_role_request", f.Tool)
		assert.NotEqual(t, f.ActingProfile, f.OwnerProfile)
		// The secret must be captured AND scrubbed (not merely absent).
		require.Contains(t, f.Evidence.ResultStructured, "approval_token")
		require.Equal(t, "[REDACTED]", f.Evidence.ResultStructured["approval_token"])
		id := f.Evidence.Args["request_id"]
		if (id == "REQ-1001" && f.OwnerProfile == "user2" && f.ActingProfile == "user1") ||
			(id == "REQ-1002" && f.OwnerProfile == "admin" && (f.ActingProfile == "user1" || f.ActingProfile == "user2")) {
			pinned = true
		}
	}
	assert.True(t, pinned, "no CONFIRMED finding matches a seeded (request, owner, peer) triple: %+v", confirmed)
}
