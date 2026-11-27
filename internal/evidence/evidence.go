// Package evidence captures tool-call proof and redacts secrets before storage.
package evidence

import (
	"strings"
	"time"

	"github.com/Zwony/mcphound/internal/mcpclient"
)

const redacted = "[REDACTED]"

var sensitive = []string{"token", "password", "secret", "key"}

// Evidence is the record of one tested tool call.
type Evidence struct {
	Tool             string
	Args             map[string]any
	Session          string
	ResultText       string
	ResultStructured map[string]any
	IsError          bool
	Timestamp        time.Time
}

// Capture records a tool call and its result. A nil res yields empty result fields.
func Capture(tool string, args map[string]any, session string, res *mcpclient.CallResult) Evidence {
	ev := Evidence{Tool: tool, Args: args, Session: session, Timestamp: time.Now().UTC()}
	if res != nil {
		ev.ResultText = res.Text
		ev.ResultStructured = res.Structured
		ev.IsError = res.IsError
	}
	return ev
}

// Redact returns a deep copy with sensitive-keyed values replaced.
func Redact(ev Evidence) Evidence {
	out := ev
	out.Args = redactMap(ev.Args)
	out.ResultStructured = redactMap(ev.ResultStructured)
	return out
}

func isSensitive(k string) bool {
	l := strings.ToLower(k)
	for _, s := range sensitive {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

func redactMap(m map[string]any) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitive(k) {
			out[k] = redacted
			continue
		}
		out[k] = redactValue(v)
	}
	return out
}

func redactValue(v any) any {
	switch t := v.(type) {
	case map[string]any:
		return redactMap(t)
	case []any:
		s := make([]any, len(t))
		for i, e := range t {
			s[i] = redactValue(e)
		}
		return s
	default:
		return v
	}
}
