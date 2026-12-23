package ldap

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// StrictMode has no effect, so NewValidator warns once when it is set. The test
// replaces the default logger, so it does not run in parallel.
func TestNewValidator_WarnsAboutStrictMode(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	for strict, want := range map[bool]int{true: 1, false: 0} {
		var logged strings.Builder
		slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
		config := DefaultValidationConfig()
		config.StrictMode = strict
		NewValidator(config).ValidateDN("CN=test,DC=example,DC=com")
		assert.Equal(t, want, strings.Count(logged.String(), "validation_strict_mode_has_no_effect"), logged.String())
	}
}
