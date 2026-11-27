package discovery

import (
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"unicode"
)

var verbTokens = map[string]bool{
	"create": true, "add": true, "new": true, "submit": true, "post": true, "upload": true,
	"get": true, "list": true, "read": true, "search": true, "view": true,
	"fetch": true, "find": true, "show": true,
	"update": true, "set": true, "apply": true, "change": true,
	"delete": true, "remove": true,
}

// splitWords splits a tool name on separators and camelCase boundaries and lowercases it.
func splitWords(name string) []string {
	var words []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			words = append(words, strings.ToLower(string(cur)))
			cur = nil
		}
	}
	for _, r := range name {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ':
			flush()
		case unicode.IsUpper(r):
			flush()
			cur = append(cur, r)
		default:
			cur = append(cur, r)
		}
	}
	flush()
	return words
}

func singularize(w string) string {
	switch {
	case len(w) > 4 && strings.HasSuffix(w, "ies"):
		return w[:len(w)-3] + "y"
	case len(w) > 4 && (strings.HasSuffix(w, "sses") || strings.HasSuffix(w, "xes") ||
		strings.HasSuffix(w, "ches") || strings.HasSuffix(w, "shes") ||
		strings.HasSuffix(w, "zes") || strings.HasSuffix(w, "uses")):
		return w[:len(w)-2]
	case len(w) > 3 && strings.HasSuffix(w, "s") &&
		!strings.HasSuffix(w, "ss") && !strings.HasSuffix(w, "us") && !strings.HasSuffix(w, "is"):
		return w[:len(w)-1]
	}
	return w
}

// resourceType derives a resource type from a tool name by stripping the
// leading verb token and singularizing the last word. Shared by creation and
// content discovery so both produce matching types.
func resourceType(tool string) string {
	parts := splitWords(tool)
	if len(parts) > 1 && verbTokens[parts[0]] {
		parts = parts[1:]
	}
	if len(parts) == 0 {
		return ""
	}
	parts[len(parts)-1] = singularize(parts[len(parts)-1])
	return strings.Join(parts, "_")
}

// idString renders an ID value without exponent notation for JSON numbers.
func idString(v any) string {
	switch x := v.(type) {
	case float64:
		return strconv.FormatFloat(x, 'f', -1, 64)
	case float32:
		return strconv.FormatFloat(float64(x), 'f', -1, 32)
	case json.Number:
		return x.String()
	case string:
		return x
	}
	return fmt.Sprint(v)
}

// scalar returns the string form of a non-empty scalar value.
func scalar(v any) (string, bool) {
	switch v.(type) {
	case string, float64, float32, json.Number, bool, int, int64:
		s := idString(v)
		return s, strings.TrimSpace(s) != ""
	}
	return "", false
}

func normIdentity(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// ResourceType is the exported form of resourceType, for packages that must
// derive the same resource type from a tool name.
func ResourceType(tool string) string { return resourceType(tool) }
