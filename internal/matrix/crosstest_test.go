package matrix

import (
	"testing"

	"github.com/Zwony/mcphound/internal/config"
	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/toolspec"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var profs = []config.Profile{
	{Name: "user1"}, {Name: "user2"}, {Name: "admin", Privileged: true},
}

func readTool() toolspec.Tool {
	return toolspec.Tool{Name: "get_role_request", Class: toolspec.Read, IDParams: []string{"request_id"}}
}

func find(cs []Candidate, kind, acting string) *Candidate {
	for i := range cs {
		if cs[i].Kind == kind && cs[i].ActingProfile == acting {
			return &cs[i]
		}
	}
	return nil
}

func TestBOLAPeerIncludedPrivilegedExcluded(t *testing.T) {
	pairs := []discovery.OwnershipPair{{Profile: "user2", ResourceType: "request", ResourceID: "REQ-1001"}}
	cs := BuildMatrix(pairs, profs, []toolspec.Tool{readTool()}, nil, false, false, false)
	c := find(cs, "BOLA", "user1")
	require.NotNil(t, c)
	assert.Equal(t, "user2", c.OwnerProfile)
	assert.Equal(t, "get_role_request", c.Tool)
	assert.Equal(t, map[string]any{"request_id": "REQ-1001"}, c.Args)
	assert.Nil(t, find(cs, "BOLA", "admin"))
	assert.Nil(t, find(cs, "BOLA", "user2"))
}

func TestBOLALastTokenMatch(t *testing.T) {
	for _, rt := range []string{"request", "my_request"} {
		pairs := []discovery.OwnershipPair{{Profile: "user2", ResourceType: rt, ResourceID: "R1"}}
		cs := BuildMatrix(pairs, profs, []toolspec.Tool{readTool()}, nil, false, false, false)
		assert.NotNil(t, find(cs, "BOLA", "user1"), rt)
	}
	pairs := []discovery.OwnershipPair{{Profile: "user2", ResourceType: "order", ResourceID: "R1"}}
	assert.Empty(t, BuildMatrix(pairs, profs, []toolspec.Tool{readTool()}, nil, false, false, false))
}

func TestBOLASkipsNoIDParams(t *testing.T) {
	pairs := []discovery.OwnershipPair{{Profile: "user2", ResourceType: "request", ResourceID: "R1"}}
	tl := toolspec.Tool{Name: "list_requests", Class: toolspec.Read}
	assert.Empty(t, BuildMatrix(pairs, profs, []toolspec.Tool{tl}, nil, false, false, false))
}

func TestBFLA(t *testing.T) {
	tl := toolspec.Tool{Name: "admin_operation", Class: toolspec.Unknown}
	baseline := map[string]map[string]bool{"admin": {"admin_operation": true}}
	cs := BuildMatrix(nil, profs, []toolspec.Tool{tl}, baseline, false, false, true)
	c := find(cs, "BFLA", "user1")
	require.NotNil(t, c)
	assert.Equal(t, "admin", c.OwnerProfile)
	assert.Nil(t, find(cs, "BFLA", "admin"))
	assert.Empty(t, BuildMatrix(nil, profs, []toolspec.Tool{tl}, nil, false, false, false))
}

func TestWriteDeleteGating(t *testing.T) {
	pairs := []discovery.OwnershipPair{{Profile: "user2", ResourceType: "request", ResourceID: "R1"}}
	w := toolspec.Tool{Name: "update_request", Class: toolspec.Write, IDParams: []string{"id"}}
	d := toolspec.Tool{Name: "delete_request", Class: toolspec.Delete, IDParams: []string{"id"}}
	tools := []toolspec.Tool{w, d}
	assert.Empty(t, BuildMatrix(pairs, profs, tools, nil, false, false, false))
	cs := BuildMatrix(pairs, profs, tools, nil, true, false, false)
	require.Len(t, cs, 1)
	assert.Equal(t, "update_request", cs[0].Tool)
	cs = BuildMatrix(pairs, profs, tools, nil, false, true, false)
	require.Len(t, cs, 1)
	assert.Equal(t, "delete_request", cs[0].Tool)
}

func TestBFLAGating(t *testing.T) {
	tl := toolspec.Tool{Name: "delete_account", Class: toolspec.Delete}
	baseline := map[string]map[string]bool{"admin": {"delete_account": true}}
	assert.Empty(t, BuildMatrix(nil, profs, []toolspec.Tool{tl}, baseline, true, false, false))
	assert.NotNil(t, find(BuildMatrix(nil, profs, []toolspec.Tool{tl}, baseline, false, true, false), "BFLA", "user1"))
	wt := toolspec.Tool{Name: "update_role", Class: toolspec.Write}
	cr := toolspec.Tool{Name: "create_user", Class: toolspec.Create}
	b2 := map[string]map[string]bool{"admin": {"update_role": true, "create_user": true}}
	assert.Empty(t, BuildMatrix(nil, profs, []toolspec.Tool{wt, cr}, b2, false, true, false))
	assert.Len(t, BuildMatrix(nil, profs, []toolspec.Tool{wt, cr}, b2, true, false, false), 4)
}

func TestBFLAUnknownNeedsProbeUnknown(t *testing.T) {
	tl := toolspec.Tool{Name: "admin_operation", Class: toolspec.Unknown}
	baseline := map[string]map[string]bool{"admin": {"admin_operation": true}}
	assert.Empty(t, BuildMatrix(nil, profs, []toolspec.Tool{tl}, baseline, true, true, false))
	assert.NotNil(t, find(BuildMatrix(nil, profs, []toolspec.Tool{tl}, baseline, false, false, true), "BFLA", "user1"))
}
