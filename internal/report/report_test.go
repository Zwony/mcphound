package report

import (
	"bytes"
	"encoding/json"
	"testing"

	"github.com/Zwony/mcphound/internal/evidence"
	"github.com/Zwony/mcphound/internal/matrix"
	"github.com/Zwony/mcphound/internal/verify"
	"github.com/stretchr/testify/require"
)

func sample() []Finding {
	return FromResults([]verify.Result{{
		Candidate: matrix.Candidate{Kind: "BOLA", Tool: "get_doc", ActingProfile: "bob", OwnerProfile: "alice", ResourceID: "d1"},
		Status:    "CONFIRMED",
		Evidence:  evidence.Evidence{Tool: "get_doc", Args: map[string]any{"id": "d1", "token": "SUPERSECRET"}},
	}})
}

func TestFromResultsAndJSON(t *testing.T) {
	fs := sample()
	require.Len(t, fs, 1)
	require.Equal(t, "high", fs[0].Severity)
	require.Len(t, fs[0].ID, 12)
	require.NotContains(t, fs[0].Evidence.Args["token"], "SUPERSECRET")
	var buf bytes.Buffer
	require.NoError(t, RenderJSON(&buf, fs))
	var back []Finding
	require.NoError(t, json.Unmarshal(buf.Bytes(), &back))
	require.Equal(t, "CONFIRMED", back[0].Status)
	require.Equal(t, "BOLA", back[0].Kind)
}

func TestSARIF(t *testing.T) {
	var buf bytes.Buffer
	require.NoError(t, RenderSARIF(&buf, sample()))
	var doc map[string]any
	require.NoError(t, json.Unmarshal(buf.Bytes(), &doc))
	require.Equal(t, "2.1.0", doc["version"])
	runs := doc["runs"].([]any)
	require.Len(t, runs, 1)
	run := runs[0].(map[string]any)
	require.Equal(t, "mcphound", run["tool"].(map[string]any)["driver"].(map[string]any)["name"])
	res := run["results"].([]any)
	require.Len(t, res, 1)
	require.Equal(t, "BOLA", res[0].(map[string]any)["ruleId"])
	require.Equal(t, "error", res[0].(map[string]any)["level"])
}

func TestMarkdownAndTerminal(t *testing.T) {
	var md, term bytes.Buffer
	require.NoError(t, RenderMarkdown(&md, sample()))
	RenderTerminal(&term, sample())
	for _, s := range []string{"BOLA", "CONFIRMED", "get_doc", "bob", "alice"} {
		require.Contains(t, md.String(), s)
		require.Contains(t, term.String(), s)
	}
	require.NotContains(t, md.String(), "SUPERSECRET")
}
