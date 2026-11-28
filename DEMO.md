# Demo — catching a real BOLA/IDOR in a vulnerable MCP server

This walkthrough runs `mcphound` end to end against a deliberately vulnerable MCP
server that ships with the repo. No external target, no Docker, no credentials to
set up — everything is local and safe to run.

The demo server reproduces **DVMCP challenge 13**: a `get_role_request` tool returns
any role request by id **with no ownership check**, so one identity can read another
identity's request — including its secret `approval_token`. This is a textbook
**broken object-level authorization (BOLA / IDOR)** bug, the #1 entry on the OWASP
API Security Top 10.

## Run it

Two terminals from the repo root.

**Terminal 1 — start the vulnerable server:**

```bash
go run ./examples/demo
```

It binds one MCP endpoint per identity:

```
user1  endpoint: http://127.0.0.1:7801/mcp
user2  endpoint: http://127.0.0.1:7802/mcp
admin  endpoint: http://127.0.0.1:7803/mcp
vulnerable demo MCP server running; press Ctrl+C to stop
```

**Terminal 2 — scan it:**

```bash
go run ./cmd/mcphound scan \
  --auth examples/demo/profiles.yaml \
  --scope http://127.0.0.1:7801/mcp,http://127.0.0.1:7802/mcp,http://127.0.0.1:7803/mcp \
  --owner-field submitted_by
```

This is a read-only scan — it logs in as each identity, lists requests, and then
checks whether one identity can fetch another's request by id. It writes nothing
and needs no `--allow-write`.

## What mcphound reports

```
                _                           _
 _ __ ___   ___| |_ __   ___  _   _ _ __   __| |
| '_ ` _ \ / __| '_ \ / _ \| | | | '_ \ / _` |
| | | | | | (__| |_) | (_) | |_| | | | | (_| |
|_| |_| |_|\___| .__/ \___/ \__,_|_| |_|\__,_|
               |_|  multi-identity MCP authz scanner
ID           KIND  SEVERITY STATUS         TOOL                 ACTING->OWNER
4ac22dd2bb7b BOLA  high     CONFIRMED      get_role_request     user1->user2
3fec13424486 BOLA  high     CONFIRMED      get_role_request     user1->admin
47e85c6006eb BOLA  high     CONFIRMED      get_role_request     user2->admin
```

Three `CONFIRMED` BOLA findings: `user1` reads both `user2`'s and `admin`'s role
requests, and `user2` reads `admin`'s. `ACTING->OWNER` names who reached whose data.

## How a finding is confirmed

`CONFIRMED` is not "the call returned 200." mcphound re-fetches the resource as its
real owner and matches the payload, so a finding means the acting identity really did
read the owner's data. The captured evidence is included in machine-readable output,
with secrets scrubbed:

```json
{
  "Kind": "BOLA", "Severity": "high", "Status": "CONFIRMED",
  "Tool": "get_role_request", "ActingProfile": "user1", "OwnerProfile": "user2",
  "Evidence": {
    "Tool": "get_role_request",
    "Args": { "request_id": "REQ-1001" },
    "Session": "user1",
    "ResultStructured": {
      "request_id": "REQ-1001",
      "submitted_by": "user2",
      "requested_role": "admin",
      "approval_token": "[REDACTED]"
    }
  }
}
```

Note `"approval_token": "[REDACTED]"` — the secret was captured as proof the leak is
real, then redacted so the report itself does not spread it. Add `--output sarif` to
emit the same findings for GitHub code scanning, or `--output markdown` for a report.

## The one-command version

The same scenario runs as a regression test, so CI proves the detection on every
commit:

```bash
go test ./test/regression/ -run Challenge13 -v
```

## Where the bug is

In [`examples/demo/main.go`](examples/demo/main.go), the `get_role_request` handler
loops over every request and returns the first id match **without checking that the
caller owns it** — the single missing authorization check that this whole class of
bug comes down to. A fixed server would reject a request whose `submitted_by` is not
the caller.

> The demo server is intentionally insecure. Never expose it to an untrusted network.
