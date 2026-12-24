package ldap

import (
	"log/slog"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

// StrictMode and AllowedObjectClasses have no effect, so NewValidator warns once
// for each that is set. The test replaces the default logger, so it does not run
// in parallel.
func TestNewValidator_WarnsAboutUnreadSettings(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	for name, tt := range map[string]struct {
		set  func(*ValidationConfig)
		want []string
	}{
		"defaults":             {func(*ValidationConfig) {}, nil},
		"StrictMode":           {func(c *ValidationConfig) { c.StrictMode = true }, []string{"StrictMode"}},
		"AllowedObjectClasses": {func(c *ValidationConfig) { c.AllowedObjectClasses = []string{"person"} }, []string{"AllowedObjectClasses"}},
		"both": {func(c *ValidationConfig) { c.StrictMode, c.AllowedObjectClasses = true, []string{"person"} },
			[]string{"StrictMode", "AllowedObjectClasses"}},
	} {
		t.Run(name, func(t *testing.T) {
			var logged strings.Builder
			slog.SetDefault(slog.New(slog.NewTextHandler(&logged, nil)))
			config := DefaultValidationConfig()
			tt.set(config)
			NewValidator(config).ValidateDN("CN=test,DC=example,DC=com")

			assert.Equal(t, len(tt.want), strings.Count(logged.String(), "validation_setting_has_no_effect"), logged.String())
			for _, setting := range tt.want {
				assert.Contains(t, logged.String(), "setting="+setting)
			}
		})
	}
}
