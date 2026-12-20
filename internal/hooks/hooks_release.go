//go:build !testhooks

// Package hooks holds test-only fault, pause and override points. The release
// build contains no code that reads any file or environment variable.
package hooks

// Fault is a no-op in release builds.
func Fault(point string) {}

// Pause is a no-op in release builds.
func Pause(point string) {}

// Override reports no override in release builds.
func Override(key string) (string, bool) { return "", false }
