// Package evidence captures tool-call proof and redacts secrets before storage.
package evidence

import (
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Zwony/mcphound/internal/mcpclient"
)

const redacted = "[REDACTED]"

// minSecretLen guards against mangling free text by replacing very short values.
const minSecretLen = 3

var sensitive = []string{"token", "password", "secret", "key"}

// inlineSecret matches key=value / key: value / "key": "value" forms in free text.
var inlineSecret = regexp.MustCompile(`(?i)((?:token|password|secret|key)["']?\s*[=:]\s*)("[^"]*"|'[^']*'|[^\s,;&"'}]+)`)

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

// Redact returns a deep copy with sensitive-keyed values replaced. Sensitive
// scalar values are also scrubbed from ResultText, along with inline
// key=value secrets.
func Redact(ev Evidence) Evidence {
	out := ev
	var secrets []string
	out.Args = redactMap(ev.Args, &secrets)
	out.ResultStructured = redactMap(ev.ResultStructured, &secrets)
	out.ResultText = scrubText(ev.ResultText, secrets)
	return out
}

func scrubText(text string, secrets []string) string {
	if text == "" {
		return text
	}
	// Longest first so a value containing another is replaced whole.
	sort.Slice(secrets, func(i, j int) bool { return len(secrets[i]) > len(secrets[j]) })
	for _, sv := range secrets {
		text = strings.ReplaceAll(text, sv, redacted)
	}
	return inlineSecret.ReplaceAllStringFunc(text, func(m string) string {
		sub := inlineSecret.FindStringSubmatch(m)
		val := sub[2]
		if strings.Trim(val, `"'`) == redacted {
			return m
		}
		if len(val) >= 2 && (val[0] == '"' || val[0] == '\'') {
			return sub[1] + string(val[0]) + redacted + string(val[0])
		}
		return sub[1] + redacted
	})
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

// collect gathers the scalar string values beneath v.
func collect(v any, secrets *[]string) {
	switch t := v.(type) {
	case string:
		if len(t) >= minSecretLen {
			*secrets = append(*secrets, t)
		}
	case map[string]any:
		for _, e := range t {
			collect(e, secrets)
		}
	case []any:
		for _, e := range t {
			collect(e, secrets)
		}
	}
}

func redactMap(m map[string]any, secrets *[]string) map[string]any {
	if m == nil {
		return nil
	}
	out := make(map[string]any, len(m))
	for k, v := range m {
		if isSensitive(k) {
			collect(v, secrets)
			out[k] = redacted
			continue
		}
		out[k] = redactValue(v, secrets)
	}
	return out
}

func redactValue(v any, secrets *[]string) any {
	switch t := v.(type) {
	case map[string]any:
		return redactMap(t, secrets)
	case []any:
		s := make([]any, len(t))
		for i, e := range t {
			s[i] = redactValue(e, secrets)
		}
		return s
	default:
		return v
	}
}
