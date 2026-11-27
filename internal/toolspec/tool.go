// Package toolspec models an MCP server's tool manifest and classifies tools
// by what they do (create/read/write/delete) and which arguments carry IDs.
package toolspec

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"unicode"

	"github.com/Zwony/mcphound/internal/mcpclient"
)

// Class is the kind of operation a tool performs.
type Class string

// Tool classes.
const (
	Create  Class = "create"
	Read    Class = "read"
	Write   Class = "write"
	Delete  Class = "delete"
	Unknown Class = "unknown"
)

// Tool is one classified tool from the manifest.
type Tool struct {
	Name        string
	Description string
	Class       Class
	IDParams    []string
	InputSchema map[string]any
}

var prefixClass = map[string]Class{
	"create": Create, "add": Create, "new": Create, "submit": Create,
	"get": Read, "list": Read, "read": Read, "search": Read, "view": Read,
	"update": Write, "set": Write, "apply": Write, "change": Write,
	"delete": Delete, "remove": Delete,
}

// firstToken returns the lowercase leading word of a snake_case, kebab-case or camelCase name.
func firstToken(name string) string {
	var b strings.Builder
	for i, r := range name {
		if r == '_' || r == '-' || r == ' ' || r == '.' {
			break
		}
		if i > 0 && unicode.IsUpper(r) {
			break
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}

// Classify guesses a tool's class from the leading token of its name.
func Classify(name string) Class {
	if c, ok := prefixClass[firstToken(name)]; ok {
		return c
	}
	return Unknown
}

func idParams(schema map[string]any) []string {
	props, _ := schema["properties"].(map[string]any)
	var ids []string
	for n := range props {
		if n == "id" || strings.HasSuffix(n, "_id") || strings.HasSuffix(n, "Id") {
			ids = append(ids, n)
		}
	}
	sort.Strings(ids)
	return ids
}

// LoadManifest lists the server's tools, classifies them (overrides win over
// the name heuristic) and extracts ID-like parameters.
func LoadManifest(ctx context.Context, s *mcpclient.Session, overrides map[string]Class) ([]Tool, error) {
	infos, err := s.ListTools(ctx)
	if err != nil {
		return nil, fmt.Errorf("load manifest: %w", err)
	}
	tools := make([]Tool, 0, len(infos))
	for _, in := range infos {
		cls := Classify(in.Name)
		if o, ok := overrides[in.Name]; ok {
			cls = o
		}
		tools = append(tools, Tool{
			Name: in.Name, Description: in.Description, Class: cls,
			IDParams: idParams(in.InputSchema), InputSchema: in.InputSchema,
		})
	}
	return tools, nil
}
