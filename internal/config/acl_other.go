//go:build !darwin

package config

// aclGrantsWrite: ACL inspection is implemented for the Mac only (SPEC 9.2).
func aclGrantsWrite(string) (bool, error) { return false, nil }
