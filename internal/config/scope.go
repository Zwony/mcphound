package config

// ScopeConfig bounds what mcphound is allowed to do.
type ScopeConfig struct {
	AllowedURLs   []string
	RatePerSecond float64
	AllowWrite    bool
	AllowDelete   bool
	DryRun        bool
	ProbeUnknown  bool // opt-in: probe tools of unknown effect
	Yes           bool
	OwnerFields   []string
}

// DefaultScope returns a conservative scope: read-only, 5 req/s.
func DefaultScope(urls []string) ScopeConfig {
	return ScopeConfig{
		AllowedURLs:   urls,
		RatePerSecond: 5,
		OwnerFields:   []string{"owner_id", "user_id", "userId", "owner"},
	}
}
