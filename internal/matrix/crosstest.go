// Package matrix builds the list of cross-identity authorization tests (BOLA
// and BFLA candidates) from ownership pairs, profiles and the tool manifest.
package matrix

import (
	"strings"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/toolspec"
)

// Candidate is one authorization test to execute.
type Candidate struct {
	Kind          string // "BOLA" or "BFLA"
	Tool          string
	Args          map[string]any
	ActingProfile string
	OwnerProfile  string
	ResourceType  string
	ResourceID    string
}

// lastToken returns the substring after the final '_' (or s if none).
func lastToken(s string) string {
	if i := strings.LastIndex(s, "_"); i >= 0 {
		return s[i+1:]
	}
	return s
}

func classAllowed(c toolspec.Class, allowWrite, allowDelete bool) bool {
	switch c {
	case toolspec.Read:
		return true
	case toolspec.Write:
		return allowWrite
	case toolspec.Delete:
		return allowDelete
	}
	return false
}

// bflaAllowed gates BFLA probes: Read always; Unknown only with probeUnknown;
// Write/Create need allowWrite; Delete needs allowDelete.
func bflaAllowed(c toolspec.Class, allowWrite, allowDelete, probeUnknown bool) bool {
	switch c {
	case toolspec.Unknown:
		return probeUnknown
	case toolspec.Write, toolspec.Create:
		return allowWrite
	case toolspec.Delete:
		return allowDelete
	}
	return true
}

// BuildMatrix returns BOLA candidates (non-privileged actor touching a peer's
// resource) and BFLA candidates (tool succeeded for a privileged profile in the
// baseline but not for a peer). baseline[profile][tool] means the tool
// succeeded for that profile in the baseline pass.
func BuildMatrix(pairs []discovery.OwnershipPair, profiles []config.Profile, tools []toolspec.Tool,
	baseline map[string]map[string]bool, allowWrite, allowDelete, probeUnknown bool) []Candidate {
	var out []Candidate

	for _, pair := range pairs {
		pt := lastToken(pair.ResourceType)
		for _, actor := range profiles {
			if actor.Name == pair.Profile || actor.Privileged {
				continue
			}
			for _, tool := range tools {
				if !classAllowed(tool.Class, allowWrite, allowDelete) || len(tool.IDParams) == 0 {
					continue
				}
				if lastToken(discovery.ResourceType(tool.Name)) != pt {
					continue
				}
				out = append(out, Candidate{
					Kind:          "BOLA",
					Tool:          tool.Name,
					Args:          map[string]any{tool.IDParams[0]: pair.ResourceID},
					ActingProfile: actor.Name,
					OwnerProfile:  pair.Profile,
					ResourceType:  pair.ResourceType,
					ResourceID:    pair.ResourceID,
				})
			}
		}
	}

	// BFLA findings surface as SUSPECTED for manual review; there is no automated
	// confirmation signal for them yet.
	for _, tool := range tools {
		if !bflaAllowed(tool.Class, allowWrite, allowDelete, probeUnknown) {
			continue
		}
		for _, priv := range profiles {
			if !priv.Privileged || !baseline[priv.Name][tool.Name] {
				continue
			}
			for _, peer := range profiles {
				if peer.Privileged || baseline[peer.Name][tool.Name] {
					continue
				}
				out = append(out, Candidate{
					Kind:          "BFLA",
					Tool:          tool.Name,
					ActingProfile: peer.Name,
					OwnerProfile:  priv.Name,
				})
			}
			break
		}
	}
	return out
}
