package discovery

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestConfirmDiscoveryWrite_AutoYesSkipsPrompt(t *testing.T) {
	called := false
	ok := ConfirmDiscoveryWrite(2, "http://x", true, func(string) bool { called = true; return false })
	assert.True(t, ok)
	assert.False(t, called)
}

func TestConfirmDiscoveryWrite_MessageFormat(t *testing.T) {
	var got string
	ConfirmDiscoveryWrite(3, "http://t", false, func(m string) bool { got = m; return true })
	assert.Equal(t, "Will create test resources for 3 identities on http://t, automatically deleted at the end of the scan. Continue? [y/N]", got)
}

func TestConfirmDiscoveryWrite_Declined(t *testing.T) {
	assert.False(t, ConfirmDiscoveryWrite(1, "t", false, func(string) bool { return false }))
	assert.True(t, ConfirmDiscoveryWrite(1, "t", false, func(string) bool { return true }))
}
