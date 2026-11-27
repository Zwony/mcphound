package discovery

import (
	"context"
	"slices"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/mcpclient"
	"github.com/Zwony/mcphound/internal/toolspec"
)

// LowConfidencePair is an ownership guess from a list endpoint whose results
// overlap heavily across identities, so it cannot be trusted as ownership.
type LowConfidencePair struct {
	OwnershipPair
	OverlapRatio float64
}

// DiscoverByDiff calls each Read tool once per profile and compares the ID
// sets. Pairwise overlap (Jaccard) at or below overlapThreshold yields
// confident pairs for IDs seen by exactly one profile; above it the tool leaks
// shared data, so every observed ID is reported as low confidence instead.
func DiscoverByDiff(ctx context.Context, sessions map[string]*mcpclient.Session, profiles []config.Profile, listTools []toolspec.Tool, overlapThreshold float64) ([]OwnershipPair, []LowConfidencePair, error) {
	names := make([]string, 0, len(profiles))
	for _, p := range profiles {
		if sessions[p.Name] != nil {
			names = append(names, p.Name)
		}
	}
	slices.Sort(names)

	var pairs []OwnershipPair
	var low []LowConfidencePair
	for _, tl := range listTools {
		if tl.Class != toolspec.Read {
			continue
		}
		rt := resourceType(tl.Name)
		sets := map[string]map[string]bool{}
		var have []string
		for _, n := range names {
			res, err := sessions[n].Call(ctx, tl.Name, nil)
			if err != nil || res.IsError || res.Structured == nil {
				continue
			}
			set := map[string]bool{}
			walk(res.Structured, func(rec map[string]any) {
				if id, ok := recordID(rec, tl.IDParams, rt); ok {
					set[id] = true
				}
			})
			sets[n] = set
			have = append(have, n)
		}
		if len(have) < 2 {
			continue
		}

		maxOverlap := 0.0
		owners := map[string][]string{}
		for i, a := range have {
			for _, b := range have[i+1:] {
				if r := jaccard(sets[a], sets[b]); r > maxOverlap {
					maxOverlap = r
				}
			}
			for id := range sets[a] {
				owners[id] = append(owners[id], a)
			}
		}
		ids := make([]string, 0, len(owners))
		for id := range owners {
			ids = append(ids, id)
		}
		slices.Sort(ids)

		if maxOverlap > overlapThreshold {
			for _, id := range ids {
				for _, o := range owners[id] {
					low = append(low, LowConfidencePair{
						OwnershipPair: OwnershipPair{Profile: o, ResourceType: rt, ResourceID: id},
						OverlapRatio:  maxOverlap,
					})
				}
			}
			continue
		}
		for _, id := range ids {
			if len(owners[id]) == 1 {
				pairs = append(pairs, OwnershipPair{Profile: owners[id][0], ResourceType: rt, ResourceID: id})
			}
		}
	}
	return pairs, low, nil
}

func jaccard(a, b map[string]bool) float64 {
	inter := 0
	for id := range a {
		if b[id] {
			inter++
		}
	}
	union := len(a) + len(b) - inter
	if union == 0 {
		return 0
	}
	return float64(inter) / float64(union)
}
