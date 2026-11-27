// Package fakemcp provides an in-process streamable-http MCP server for tests.
package fakemcp

import (
	"context"
	"net/http/httptest"
	"testing"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

// Result is what a tool handler returns.
type Result struct {
	Text       string
	Structured map[string]any // optional structuredContent
	IsError    bool
}

// Handler implements a fake tool; args are the decoded call arguments.
type Handler func(ctx context.Context, args map[string]any) Result

// Tool is one caller-supplied tool.
type Tool struct {
	Name        string
	Description string  // optional, advertised by list_tools
	Params      []Param // optional, advertised as the input schema
	Handler     Handler
}

// Param declares one advertised tool parameter.
type Param struct {
	Name     string
	Type     string // "string" (default), "number" or "boolean"
	Required bool
}

func toolOptions(tl Tool) []mcp.ToolOption {
	var opts []mcp.ToolOption
	if tl.Description != "" {
		opts = append(opts, mcp.WithDescription(tl.Description))
	}
	for _, p := range tl.Params {
		var po []mcp.PropertyOption
		if p.Required {
			po = append(po, mcp.Required())
		}
		switch p.Type {
		case "number":
			opts = append(opts, mcp.WithNumber(p.Name, po...))
		case "boolean":
			opts = append(opts, mcp.WithBoolean(p.Name, po...))
		default:
			opts = append(opts, mcp.WithString(p.Name, po...))
		}
	}
	return opts
}

// Server is a running fake MCP server.
type Server struct {
	// URL is the streamable-http endpoint (ends in /mcp).
	URL string
	ts  *httptest.Server
}

// Close stops the server. It is also registered with t.Cleanup by New.
func (s *Server) Close() { s.ts.Close() }

// New starts a fake MCP server exposing tools. It is closed automatically at test end.
func New(t testing.TB, tools []Tool) *Server {
	t.Helper()
	srv := server.NewMCPServer("fakemcp", "0.0.1", server.WithToolCapabilities(false))
	for _, tl := range tools {
		h := tl.Handler
		srv.AddTool(mcp.NewTool(tl.Name, toolOptions(tl)...), func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			r := h(ctx, req.GetArguments())
			var res *mcp.CallToolResult
			if r.Structured != nil {
				res = mcp.NewToolResultStructured(r.Structured, r.Text)
			} else {
				res = mcp.NewToolResultText(r.Text)
			}
			res.IsError = r.IsError
			return res, nil
		})
	}
	ts := httptest.NewServer(server.NewStreamableHTTPServer(srv))
	s := &Server{URL: ts.URL + "/mcp", ts: ts}
	t.Cleanup(s.Close)
	return s
}
