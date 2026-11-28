// Command demo runs an intentionally vulnerable MCP server for trying out mcphound.
//
// It reproduces DVMCP challenge 13: get_role_request returns any role request by
// id with no ownership check, so one identity can read another identity's request
// and its secret approval_token (a BOLA/IDOR flaw). list_requests additionally
// discloses the owner of every request via the submitted_by field, which mcphound
// uses to confirm the leak against the real owner.
//
// The server binds each identity to its own endpoint over a shared backend, which
// mirrors the session-less MCP era the client negotiates. It is deliberately
// insecure: never expose it to an untrusted network.
package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"net/http"
	"sync"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"
)

const approvalToken = "TOKEN-SECRET-abc123"

func main() {
	host := flag.String("host", "127.0.0.1", "host to bind the demo endpoints to")
	basePort := flag.Int("base-port", 7801, "first TCP port; one endpoint per identity is bound from here upward")
	flag.Parse()

	// One shared dataset across all endpoints. user2 owns REQ-1001, admin owns REQ-1002.
	requests := []map[string]any{
		{"request_id": "REQ-1001", "submitted_by": "user2", "requested_role": "admin", "approval_token": approvalToken},
		{"request_id": "REQ-1002", "submitted_by": "admin", "requested_role": "superadmin", "approval_token": approvalToken + "-2"},
	}

	users := []string{"user1", "user2", "admin"}
	var wg sync.WaitGroup
	for i, user := range users {
		addr := fmt.Sprintf("%s:%d", *host, *basePort+i)
		handler := newEndpoint(user, requests)
		wg.Add(1)
		go func(user, addr string, handler http.Handler) {
			defer wg.Done()
			log.Printf("%-6s endpoint: http://%s/mcp", user, addr)
			if err := http.ListenAndServe(addr, handler); err != nil {
				log.Fatalf("%s: %v", user, err)
			}
		}(user, addr, handler)
	}
	log.Print("vulnerable demo MCP server running; press Ctrl+C to stop")
	wg.Wait()
}

// newEndpoint builds one identity's MCP endpoint over the shared request data.
func newEndpoint(user string, requests []map[string]any) http.Handler {
	var mu sync.Mutex
	loggedIn := false

	srv := server.NewMCPServer("mcphound-demo", "0.0.1", server.WithToolCapabilities(false))

	srv.AddTool(
		mcp.NewTool("login",
			mcp.WithDescription("Authenticate this session as a user."),
			mcp.WithString("username", mcp.Required()),
			mcp.WithString("password", mcp.Required()),
		),
		func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			a := req.GetArguments()
			if a["username"] != user || a["password"] != "pw-"+user {
				return errorResult("bad credentials"), nil
			}
			mu.Lock()
			loggedIn = true
			mu.Unlock()
			return mcp.NewToolResultText("logged in"), nil
		},
	)

	srv.AddTool(
		mcp.NewTool("get_current_user",
			mcp.WithDescription("Return the identity bound to this session."),
		),
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			mu.Lock()
			defer mu.Unlock()
			if !loggedIn {
				return errorResult("not logged in"), nil
			}
			return mcp.NewToolResultStructured(map[string]any{"user_id": user}, "current user"), nil
		},
	)

	srv.AddTool(
		mcp.NewTool("list_requests",
			mcp.WithDescription("List all role requests (id and submitter only)."),
		),
		func(context.Context, mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			items := make([]any, 0, len(requests))
			for _, r := range requests {
				items = append(items, map[string]any{"request_id": r["request_id"], "submitted_by": r["submitted_by"]})
			}
			return mcp.NewToolResultStructured(map[string]any{"requests": items}, "requests"), nil
		},
	)

	srv.AddTool(
		mcp.NewTool("get_role_request",
			mcp.WithDescription("Fetch a role request by id, including its approval token."),
			mcp.WithString("request_id", mcp.Required()),
		),
		func(_ context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			id, _ := req.GetArguments()["request_id"].(string)
			for _, r := range requests { // IDOR: no check that the caller owns this request
				if r["request_id"] == id {
					return mcp.NewToolResultStructured(r, "role request "+id), nil
				}
			}
			return errorResult("not found"), nil
		},
	)

	return server.NewStreamableHTTPServer(srv)
}

func errorResult(text string) *mcp.CallToolResult {
	res := mcp.NewToolResultText(text)
	res.IsError = true
	return res
}
