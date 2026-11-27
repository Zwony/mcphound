// Package mcpclient wraps an MCP streamable-http client with scope guarding,
// optional login, and rate limiting. One Session per identity profile.
package mcpclient

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"
	"golang.org/x/time/rate"

	"github.com/Zwony/mcphound/internal/config"
)

// ErrOutOfScope is returned when a profile URL is not in the allowed scope.
var ErrOutOfScope = errors.New("url is out of scope")

// CallResult is a flattened tool result.
type CallResult struct {
	IsError    bool
	Text       string
	Structured map[string]any
}

// Session is a connected, initialized MCP session for one profile.
type Session struct {
	c       *client.Client
	limiter *rate.Limiter
	profile config.Profile
}

// Connect connects as profile p, initializes, and logs in if configured.
func Connect(ctx context.Context, scope config.ScopeConfig, p config.Profile) (*Session, error) {
	if !slices.Contains(scope.AllowedURLs, p.URL) {
		return nil, fmt.Errorf("%w: %s", ErrOutOfScope, p.URL)
	}
	var opts []transport.StreamableHTTPCOption
	if len(p.Headers) > 0 {
		opts = append(opts, transport.WithHTTPHeaders(p.Headers))
	}
	c, err := client.NewStreamableHttpClient(p.URL, opts...)
	if err != nil {
		return nil, fmt.Errorf("create client for %s: %w", p.Name, err)
	}
	if err := c.Start(ctx); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("start client for %s: %w", p.Name, err)
	}
	initReq := mcp.InitializeRequest{}
	initReq.Params.ProtocolVersion = mcp.LATEST_PROTOCOL_VERSION
	initReq.Params.ClientInfo = mcp.Implementation{Name: "mcphound", Version: "0.1.0"}
	if _, err := c.Initialize(ctx, initReq); err != nil {
		_ = c.Close()
		return nil, fmt.Errorf("initialize %s: %w", p.Name, err)
	}

	lim := rate.NewLimiter(rate.Inf, 1)
	if scope.RatePerSecond > 0 {
		lim = rate.NewLimiter(rate.Limit(scope.RatePerSecond), 1)
	}
	s := &Session{c: c, limiter: lim, profile: p}

	if p.LoginTool != "" {
		res, err := s.Call(ctx, p.LoginTool, p.LoginArgs)
		if err != nil {
			_ = c.Close()
			return nil, fmt.Errorf("login %s: %w", p.Name, err)
		}
		if res.IsError {
			_ = c.Close()
			return nil, fmt.Errorf("login %s failed: %s", p.Name, res.Text)
		}
	}
	return s, nil
}

// Call invokes a tool, honouring the rate limit.
func (s *Session) Call(ctx context.Context, tool string, args map[string]any) (*CallResult, error) {
	if err := s.limiter.Wait(ctx); err != nil {
		return nil, err
	}
	req := mcp.CallToolRequest{}
	req.Params.Name = tool
	req.Params.Arguments = args
	res, err := s.c.CallTool(ctx, req)
	if err != nil {
		return nil, fmt.Errorf("call %s: %w", tool, err)
	}
	out := &CallResult{IsError: res.IsError}
	var texts []string
	for _, c := range res.Content {
		if tc, ok := mcp.AsTextContent(c); ok {
			texts = append(texts, tc.Text)
		}
	}
	out.Text = strings.Join(texts, "\n")
	if res.StructuredContent != nil {
		if m, ok := res.StructuredContent.(map[string]any); ok {
			out.Structured = m
		} else if b, err := json.Marshal(res.StructuredContent); err == nil {
			var m map[string]any
			if json.Unmarshal(b, &m) == nil {
				out.Structured = m
			}
		}
	}
	return out, nil
}

// ToolInfo is a tool advertised by the server's list_tools.
type ToolInfo struct {
	Name        string
	Description string
	InputSchema map[string]any // raw JSON-schema object
}

// ListTools returns every tool the server advertises, following pagination.
func (s *Session) ListTools(ctx context.Context) ([]ToolInfo, error) {
	var out []ToolInfo
	req := mcp.ListToolsRequest{}
	for {
		if err := s.limiter.Wait(ctx); err != nil {
			return nil, err
		}
		res, err := s.c.ListTools(ctx, req)
		if err != nil {
			return nil, fmt.Errorf("list tools: %w", err)
		}
		for _, t := range res.Tools {
			schema := map[string]any{}
			if len(t.RawInputSchema) > 0 {
				_ = json.Unmarshal(t.RawInputSchema, &schema)
			} else if b, err := json.Marshal(t.InputSchema); err == nil {
				_ = json.Unmarshal(b, &schema)
			}
			out = append(out, ToolInfo{Name: t.Name, Description: t.Description, InputSchema: schema})
		}
		if res.NextCursor == "" {
			return out, nil
		}
		req.Params.Cursor = res.NextCursor
	}
}

// Identity returns the profile name this session acts as.
func (s *Session) Identity() string { return s.profile.Name }

// Close releases the underlying connection.
func (s *Session) Close() error { return s.c.Close() }
