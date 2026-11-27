package evidence

import (
	"testing"

	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRedactArgs(t *testing.T) {
	ev := Evidence{Args: map[string]any{"password": "p", "token": "t", "Accept": "json"}}
	out := Redact(ev)
	assert.Equal(t, "[REDACTED]", out.Args["password"])
	assert.Equal(t, "[REDACTED]", out.Args["token"])
	assert.Equal(t, "json", out.Args["Accept"])
	assert.Equal(t, "p", ev.Args["password"])
}

func TestRedactNestedResult(t *testing.T) {
	ev := Evidence{ResultStructured: map[string]any{
		"id":     1,
		"secret": "s",
		"user":   map[string]any{"API_Key": "k", "name": "n"},
		"items":  []any{map[string]any{"accessToken": "x", "v": 2}, "plain"},
	}}
	out := Redact(ev)
	assert.Equal(t, 1, out.ResultStructured["id"])
	assert.Equal(t, "[REDACTED]", out.ResultStructured["secret"])
	u := out.ResultStructured["user"].(map[string]any)
	assert.Equal(t, "[REDACTED]", u["API_Key"])
	assert.Equal(t, "n", u["name"])
	it := out.ResultStructured["items"].([]any)
	m := it[0].(map[string]any)
	assert.Equal(t, "[REDACTED]", m["accessToken"])
	assert.Equal(t, 2, m["v"])
	assert.Equal(t, "plain", it[1])
	// original untouched
	assert.Equal(t, "s", ev.ResultStructured["secret"])
	assert.Equal(t, "k", ev.ResultStructured["user"].(map[string]any)["API_Key"])
	assert.Equal(t, "x", ev.ResultStructured["items"].([]any)[0].(map[string]any)["accessToken"])
}

func TestCapture(t *testing.T) {
	ev := Capture("t", map[string]any{"a": 1}, "alice", &mcpclient.CallResult{IsError: true, Text: "hi", Structured: map[string]any{"x": 1}})
	require.Equal(t, "t", ev.Tool)
	assert.Equal(t, "alice", ev.Session)
	assert.Equal(t, "hi", ev.ResultText)
	assert.True(t, ev.IsError)
	assert.False(t, ev.Timestamp.IsZero())
	nilEv := Capture("t", nil, "s", nil)
	assert.Equal(t, "", nilEv.ResultText)
}

func TestRedactResultTextStructuredSecret(t *testing.T) {
	ev := Evidence{
		ResultText:       "here is your api key: HUNTER2VALUE ok; also HUNTER2VALUE again",
		ResultStructured: map[string]any{"api_key": "HUNTER2VALUE", "name": "n"},
	}
	out := Redact(ev)
	assert.NotContains(t, out.ResultText, "HUNTER2VALUE")
	assert.Equal(t, "[REDACTED]", out.ResultStructured["api_key"])
	assert.Contains(t, ev.ResultText, "HUNTER2VALUE") // input not mutated
}

func TestRedactResultTextInlinePattern(t *testing.T) {
	ev := Evidence{ResultText: `go token=SUPERSECRET&x=1 and "secret": "abc123" and password: hunter2 done`}
	out := Redact(ev)
	assert.NotContains(t, out.ResultText, "SUPERSECRET")
	assert.NotContains(t, out.ResultText, "abc123")
	assert.NotContains(t, out.ResultText, "hunter2")
	assert.Contains(t, out.ResultText, "token=[REDACTED]")
	assert.Contains(t, out.ResultText, "x=1")
	assert.Contains(t, out.ResultText, "done")
}
