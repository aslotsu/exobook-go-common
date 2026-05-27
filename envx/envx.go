package envx

import (
	"os"
	"strconv"
	"strings"
)

// Get returns an environment variable value or a fallback when empty.
func Get(key, fallback string) string {
	value := strings.TrimSpace(os.Getenv(key))
	if value == "" {
		return fallback
	}
	return value
}

// GetBool parses a boolean environment variable.
// Accepted truthy values: true, 1, yes, on.
// Accepted falsy values: false, 0, no, off.
// Returns fallback for unknown or unset values.
func GetBool(key string, fallback bool) bool {
	switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
	case "true", "1", "yes", "on":
		return true
	case "false", "0", "no", "off":
		return false
	default:
		return fallback
	}
}

// GetInt parses an integer environment variable.
// Returns fallback when unset or invalid.
func GetInt(key string, fallback int) int {
	raw := strings.TrimSpace(os.Getenv(key))
	if raw == "" {
		return fallback
	}

	value, err := strconv.Atoi(raw)
	if err != nil {
		return fallback
	}
	return value
}
