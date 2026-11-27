// Package cleanup removes test resources created during discovery, using the
// creating identity's own session. It is independent of --allow-delete.
package cleanup

import (
	"context"
	"fmt"

	"github.com/Zwony/mcphound/internal/discovery"
	"github.com/Zwony/mcphound/internal/mcpclient"
)

// Cleanup runs each item's delete call on its creating profile's session.
// Items that cannot be deleted (no session, no delete tool, error result)
// are returned in failed and need manual cleanup.
func Cleanup(ctx context.Context, sessions map[string]*mcpclient.Session, items []discovery.CleanupItem) (deleted []string, failed []string) {
	for _, it := range items {
		label := fmt.Sprintf("%s: %s %v", it.Profile, it.Tool, it.Args)
		s := sessions[it.Profile]
		if s == nil || it.Tool == "" {
			failed = append(failed, label)
			continue
		}
		res, err := s.Call(ctx, it.Tool, it.Args)
		if err != nil || res == nil || res.IsError {
			failed = append(failed, label)
			continue
		}
		deleted = append(deleted, label)
	}
	return deleted, failed
}
