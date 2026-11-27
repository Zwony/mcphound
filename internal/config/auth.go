// Package config defines the auth profile and scope configuration for mcphound.
package config

import (
	"fmt"
	"os"

	"gopkg.in/yaml.v3"
)

// Profile describes one identity used to call the MCP server.
type Profile struct {
	Name          string            `yaml:"name"`
	URL           string            `yaml:"url"`
	Headers       map[string]string `yaml:"headers"`
	LoginTool     string            `yaml:"loginTool"`
	LoginArgs     map[string]any    `yaml:"loginArgs"`
	IdentityTool  string            `yaml:"identityTool"`
	IdentityField string            `yaml:"identityField"`
	Privileged    bool              `yaml:"privileged"`
}

// AuthConfig holds all identity profiles.
type AuthConfig struct {
	Profiles []Profile `yaml:"profiles"`
}

// LoadAuthConfig reads a YAML auth file; at least two profiles are required.
func LoadAuthConfig(path string) (*AuthConfig, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read auth config: %w", err)
	}
	var cfg AuthConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, fmt.Errorf("parse auth config: %w", err)
	}
	if len(cfg.Profiles) < 2 {
		return nil, fmt.Errorf("auth config needs at least 2 profiles, got %d", len(cfg.Profiles))
	}
	return &cfg, nil
}
