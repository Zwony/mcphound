package config

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestDefaultScope_Defaults(t *testing.T) {
	s := DefaultScope([]string{"http://127.0.0.1:9013/mcp"})
	assert.Equal(t, 5.0, s.RatePerSecond)
	assert.False(t, s.AllowWrite)
	assert.False(t, s.AllowDelete)
}
