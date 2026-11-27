package discovery

import "fmt"

// ConfirmDiscoveryWrite gates the one-time discovery write (test resource
// creation). With autoYes it returns true without prompting; otherwise it
// asks via the injected prompt callback.
func ConfirmDiscoveryWrite(numProfiles int, target string, autoYes bool, prompt func(msg string) bool) bool {
	if autoYes {
		return true
	}
	msg := fmt.Sprintf("Will create test resources for %d identities on %s, automatically deleted at the end of the scan. Continue? [y/N]", numProfiles, target)
	return prompt(msg)
}
