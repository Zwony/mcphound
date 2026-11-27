// Package discovery infers which resource belongs to which identity.
package discovery

import (
	"context"
	"fmt"
	"strings"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/toolspec"
)

// OwnershipPair binds a resource to the profile (or raw external owner) that owns it.
type OwnershipPair struct {
	Profile      string
	ResourceType string
	ResourceID   string
}

// CleanupItem describes a call that removes a resource created during discovery.
// Tool is empty when no matching delete tool could be found.
type CleanupItem struct {
	Profile string
	Tool    string
	Args    map[string]any
}

var verbTokens = map[string]bool{
	"create": true, "add": true, "new": true, "submit": true,
	"get": true, "list": true, "read": true, "search": true, "view": true,
	"update": true, "set": true, "apply": true, "change": true,
	"delete": true, "remove": true,
}

// resourceType derives a resource type from a tool name by stripping the
// leading verb token and trimming a trailing plural "s".
func resourceType(tool string) string {
	n := strings.ToLower(strings.NewReplacer("-", "_", ".", "_", " ", "_").Replace(tool))
	parts := strings.Split(n, "_")
	if len(parts) > 1 && verbTokens[parts[0]] {
		parts = parts[1:]
	}
	t := strings.Join(parts, "_")
	if len(t) > 3 && strings.HasSuffix(t, "s") && !strings.HasSuffix(t, "ss") {
		t = t[:len(t)-1]
	}
	return t
}

// DiscoverByCreation calls every Create tool once per profile and records the
// created resource as owned by that profile. Individual failures are skipped;
// an error is returned only if create calls were attempted and all failed.
func DiscoverByCreation(ctx context.Context, sessions map[string]*mcpclient.Session, profiles []config.Profile, tools []toolspec.Tool) ([]OwnershipPair, []CleanupItem, error) {
	var pairs []OwnershipPair
	var cleanup []CleanupItem
	attempts, failures := 0, 0
	for _, tl := range tools {
		if tl.Class != toolspec.Create {
			continue
		}
		rt := resourceType(tl.Name)
		for _, p := range profiles {
			s := sessions[p.Name]
			if s == nil {
				continue
			}
			attempts++
			res, err := s.Call(ctx, tl.Name, nil)
			if err != nil || res.IsError {
				failures++
				continue
			}
			raw, ok := res.Structured["id"]
			if !ok || raw == nil {
				failures++
				continue
			}
			id := fmt.Sprint(raw)
			pairs = append(pairs, OwnershipPair{Profile: p.Name, ResourceType: rt, ResourceID: id})
			dtool, idParam := findDelete(tools, rt)
			cleanup = append(cleanup, CleanupItem{Profile: p.Name, Tool: dtool, Args: map[string]any{idParam: id}})
		}
	}
	if attempts > 0 && failures == attempts {
		return nil, nil, fmt.Errorf("creation discovery: all %d create calls failed", attempts)
	}
	return pairs, cleanup, nil
}

func findDelete(tools []toolspec.Tool, rt string) (string, string) {
	for _, tl := range tools {
		if tl.Class == toolspec.Delete && resourceType(tl.Name) == rt {
			if len(tl.IDParams) > 0 {
				return tl.Name, tl.IDParams[0]
			}
			return tl.Name, "id"
		}
	}
	return "", "id"
}
