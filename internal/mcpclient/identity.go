package mcpclient

import (
	"context"
	"fmt"
	"strings"

	"github.com/Zwony/mcphound/internal/config"
)

// VerifyIdentitySeparation calls each profile's IdentityTool and ensures the
// resolved identity values are pairwise distinct. sessions and profiles are
// index-aligned. It returns the resolved identity per profile name.
func VerifyIdentitySeparation(ctx context.Context, sessions []*Session, profiles []config.Profile) (map[string]string, error) {
	if len(sessions) != len(profiles) {
		return nil, fmt.Errorf("identity check: %d sessions but %d profiles", len(sessions), len(profiles))
	}
	ids := make(map[string]string, len(profiles))
	seen := make(map[string]string, len(profiles)) // identity -> profile name
	for i, p := range profiles {
		res, err := sessions[i].Call(ctx, p.IdentityTool, nil)
		if err != nil {
			return nil, fmt.Errorf("profile %q: identity tool %q failed: %w", p.Name, p.IdentityTool, err)
		}
		if res.IsError {
			return nil, fmt.Errorf("profile %q: identity tool %q returned an error: %s", p.Name, p.IdentityTool, res.Text)
		}
		id, ok := lookupPath(res.Structured, p.IdentityField)
		if !ok {
			return nil, fmt.Errorf("profile %q: identity field %q missing from %q result", p.Name, p.IdentityField, p.IdentityTool)
		}
		if other, dup := seen[id]; dup {
			return nil, fmt.Errorf("profiles %q and %q resolve to the same identity %q; identities are not separated", other, p.Name, id)
		}
		seen[id] = p.Name
		ids[p.Name] = id
	}
	return ids, nil
}

func lookupPath(m map[string]any, path string) (string, bool) {
	if path == "" {
		return "", false
	}
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		mm, ok := cur.(map[string]any)
		if !ok {
			return "", false
		}
		if cur, ok = mm[part]; !ok {
			return "", false
		}
	}
	if cur == nil {
		return "", false
	}
	return fmt.Sprint(cur), true
}
