package discovery

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/toolspec"
)

// DiscoverByContentField calls each Read tool once per session and binds every
// returned record that carries an id and an owner field to the profile whose
// identity equals the owner value. Unmatched owners are kept with the raw
// owner value as Profile (an external owner is a valid cross-access target).
func DiscoverByContentField(ctx context.Context, sessions map[string]*mcpclient.Session, identities map[string]string, tools []toolspec.Tool, ownerFields []string) ([]OwnershipPair, error) {
	byIdentity := map[string]string{}
	for prof, ident := range identities {
		if cur, ok := byIdentity[ident]; !ok || prof < cur {
			byIdentity[ident] = prof
		}
	}
	names := make([]string, 0, len(sessions))
	for n := range sessions {
		names = append(names, n)
	}
	slices.Sort(names)

	var pairs []OwnershipPair
	seen := map[OwnershipPair]bool{}
	for _, tl := range tools {
		if tl.Class != toolspec.Read {
			continue
		}
		rt := resourceType(tl.Name)
		for _, n := range names {
			s := sessions[n]
			if s == nil {
				continue
			}
			res, err := s.Call(ctx, tl.Name, nil)
			if err != nil || res.IsError || res.Structured == nil {
				continue
			}
			walk(res.Structured, func(rec map[string]any) {
				id, ok := recordID(rec, tl.IDParams, ownerFields)
				if !ok {
					return
				}
				owner, ok := recordOwner(rec, ownerFields)
				if !ok {
					return
				}
				prof := owner
				if p, ok := byIdentity[owner]; ok {
					prof = p
				}
				pr := OwnershipPair{Profile: prof, ResourceType: rt, ResourceID: id}
				if !seen[pr] {
					seen[pr] = true
					pairs = append(pairs, pr)
				}
			})
		}
	}
	return pairs, nil
}

// walk visits every object nested anywhere in v.
func walk(v any, fn func(map[string]any)) {
	switch x := v.(type) {
	case map[string]any:
		fn(x)
		for _, c := range x {
			walk(c, fn)
		}
	case []any:
		for _, c := range x {
			walk(c, fn)
		}
	}
}

func recordID(rec map[string]any, idParams, ownerFields []string) (string, bool) {
	keys := append([]string{"id", "_id", "Id"}, idParams...)
	for _, k := range keys {
		if v, ok := rec[k]; ok && v != nil {
			return fmt.Sprint(v), true
		}
	}
	// Fallback: any *_id / *Id key that is not itself an owner field.
	var found []string
	for k, v := range rec {
		if (strings.HasSuffix(k, "_id") || strings.HasSuffix(k, "Id")) && !slices.Contains(ownerFields, k) && v != nil {
			found = append(found, k)
		}
	}
	if len(found) == 0 {
		return "", false
	}
	slices.Sort(found)
	return fmt.Sprint(rec[found[0]]), true
}

func recordOwner(rec map[string]any, ownerFields []string) (string, bool) {
	for _, f := range ownerFields {
		if v, ok := rec[f]; ok && v != nil {
			return fmt.Sprint(v), true
		}
	}
	return "", false
}
