package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"testing"

	"github.com/Zwony/mcphound/internal/report"
	"github.com/Zwony/mcphound/internal/scan"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const authFixture = "../config/testdata/auth_two_profiles.yaml"

func TestScanCommand_FlagWiring(t *testing.T) {
	var got scan.Options
	cmd := NewScanCommandWithRunner(func(_ context.Context, o scan.Options) (scan.Result, error) {
		got = o
		return scan.Result{}, nil
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--auth", authFixture, "--scope", "http://x/mcp", "--allow-write", "--rate", "10"})
	require.NoError(t, cmd.Execute())
	assert.True(t, got.Scope.AllowWrite)
	assert.Equal(t, []string{"http://x/mcp"}, got.Scope.AllowedURLs)
	assert.Equal(t, 10.0, got.Scope.RatePerSecond)
	assert.False(t, got.Scope.AllowDelete)
	assert.Contains(t, got.Scope.OwnerFields, "owner_id")
	require.NotNil(t, got.Confirm)
}

func TestScanCommand_OwnerFieldOverrideAndYes(t *testing.T) {
	var got scan.Options
	cmd := NewScanCommandWithRunner(func(_ context.Context, o scan.Options) (scan.Result, error) {
		got = o
		return scan.Result{}, nil
	})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--auth", authFixture, "--scope", "http://a,http://b", "--owner-field", "acct", "--yes"})
	require.NoError(t, cmd.Execute())
	assert.Equal(t, []string{"acct"}, got.Scope.OwnerFields)
	assert.Equal(t, []string{"http://a", "http://b"}, got.Scope.AllowedURLs)
	assert.True(t, got.Scope.Yes)
	assert.True(t, got.Confirm(2, "x"))
}

func TestScanCommand_JSONOutput(t *testing.T) {
	cmd := NewScanCommandWithRunner(func(context.Context, scan.Options) (scan.Result, error) {
		return scan.Result{Findings: []report.Finding{}}, nil
	})
	var out bytes.Buffer
	cmd.SetOut(&out)
	cmd.SetArgs([]string{"--auth", authFixture, "--scope", "http://x", "--output", "json"})
	require.NoError(t, cmd.Execute())
	assert.True(t, json.Valid(out.Bytes()), out.String())
}

func TestScanCommand_BadOutput(t *testing.T) {
	cmd := NewScanCommandWithRunner(func(context.Context, scan.Options) (scan.Result, error) {
		return scan.Result{}, nil
	})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&bytes.Buffer{})
	cmd.SetArgs([]string{"--auth", authFixture, "--scope", "http://x", "--output", "xml"})
	assert.Error(t, cmd.Execute())
}

func TestScanCommand_ErrorStillPrintsCleanup(t *testing.T) {
	cmd := NewScanCommandWithRunner(func(context.Context, scan.Options) (scan.Result, error) {
		return scan.Result{
			Warnings:      []string{"partial discovery"},
			CleanupFailed: []string{"delete_item o9"},
		}, errors.New("boom")
	})
	var errBuf bytes.Buffer
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetErr(&errBuf)
	cmd.SetArgs([]string{"--auth", authFixture, "--scope", "http://x"})
	require.Error(t, cmd.Execute())
	assert.Contains(t, errBuf.String(), "needs manual cleanup: delete_item o9")
	assert.Contains(t, errBuf.String(), "warning: partial discovery")
}

func TestScanCommand_ProbeUnknownFlag(t *testing.T) {
	var got scan.Options
	cmd := NewScanCommandWithRunner(func(_ context.Context, o scan.Options) (scan.Result, error) {
		got = o
		return scan.Result{}, nil
	})
	cmd.SetOut(&bytes.Buffer{})
	cmd.SetArgs([]string{"--auth", authFixture, "--scope", "http://x", "--probe-unknown"})
	require.NoError(t, cmd.Execute())
	assert.True(t, got.Scope.ProbeUnknown)
}
