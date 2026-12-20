//go:build !darwin

package record

import (
	"os"
)

// storedName returns want if a directory entry named exactly want exists in
// dir (no F_GETPATH outside darwin), else "".
func storedName(_ *os.File, dir, want string) (string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		return "", err
	}
	for _, e := range ents {
		if e.Name() == want {
			return want, nil
		}
	}
	return "", nil
}
