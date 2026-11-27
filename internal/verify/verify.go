// Package verify decides whether a candidate authorization test is a confirmed finding.
package verify

import (
	"context"
	"reflect"

	"github.com/Zwony/mcphound/internal/evidence"
	"github.com/Zwony/mcphound/internal/matrix"
	"github.com/Zwony/mcphound/internal/mcpclient"
)

// Status values.
const (
	StatusConfirmed     = "CONFIRMED"
	StatusSuspected     = "SUSPECTED"
	StatusLowConfidence = "LOW_CONFIDENCE"
	StatusRobust        = "ROBUST"
)

// Result is the verification outcome for one candidate.
type Result struct {
	Candidate           matrix.Candidate
	Status              string
	AnonymousAccessible bool
	Evidence            evidence.Evidence
}

// Verify repeat-tests each candidate, compares successful responses with the
// owner's real data, and tiers confidence. Evidence is returned unredacted.
func Verify(ctx context.Context, sessions map[string]*mcpclient.Session, anon *mcpclient.Session,
	candidates []matrix.Candidate, ownerData map[string]map[string]any, lowConfidence map[string]bool) ([]Result, error) {
	results := make([]Result, 0, len(candidates))
	for _, c := range candidates {
		if err := ctx.Err(); err != nil {
			return results, err
		}
		key := c.ResourceType + ":" + c.ResourceID
		r := Result{Candidate: c}

		var first *mcpclient.CallResult
		status := StatusSuspected
		if s := sessions[c.ActingProfile]; s != nil {
			res1, err1 := s.Call(ctx, c.Tool, c.Args)
			res2, err2 := s.Call(ctx, c.Tool, c.Args)
			first = res1
			if err1 == nil && err2 == nil && res1 != nil && res2 != nil {
				status = classify(res1, res2, ownerData, key)
			}
		}
		if lowConfidence[key] {
			status = StatusLowConfidence
		}
		r.Status = status
		r.Evidence = evidence.Capture(c.Tool, c.Args, c.ActingProfile, first)

		if anon != nil {
			if res, err := anon.Call(ctx, c.Tool, c.Args); err == nil && res != nil && !res.IsError {
				r.AnonymousAccessible = true
			}
		}
		results = append(results, r)
	}
	return results, nil
}

func classify(r1, r2 *mcpclient.CallResult, ownerData map[string]map[string]any, key string) string {
	if r1.IsError != r2.IsError {
		return StatusSuspected
	}
	if r1.IsError {
		return StatusRobust
	}
	owner := ownerData[key]
	if len(owner) == 0 {
		// Absent or empty owner data: cannot prove a real leak.
		return StatusSuspected
	}
	if len(r1.Structured) > 0 && reflect.DeepEqual(r1.Structured, owner) && reflect.DeepEqual(r2.Structured, owner) {
		return StatusConfirmed
	}
	return StatusRobust
}
