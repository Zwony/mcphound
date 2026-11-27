package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoadAuthConfig_TwoProfilesWithLoginTool(t *testing.T) {
	cfg, err := LoadAuthConfig("testdata/auth_two_profiles.yaml")
	require.NoError(t, err)
	require.Len(t, cfg.Profiles, 2)
	assert.Equal(t, "login", cfg.Profiles[0].LoginTool)
	assert.Equal(t, "user1", cfg.Profiles[0].LoginArgs["username"])
	assert.Equal(t, "get_current_user", cfg.Profiles[0].IdentityTool)
	assert.True(t, cfg.Profiles[1].Privileged)
}
