//go:build darwin

package keychain

import (
	"errors"
	"fmt"
	"os/exec"
	"reflect"
	"testing"
)

// restoreSearchList puts the snapshot back: unless the current list is read
// and equals the snapshot, the snapshot is written (also when reading failed),
// and then it must read back equal.
func restoreSearchList(before []string, read func() ([]string, error), write func([]string) error) error {
	if cur, err := read(); err == nil && reflect.DeepEqual(cur, before) {
		return nil
	}
	if err := write(before); err != nil {
		return fmt.Errorf("writing the snapshot back: %w", err)
	}
	after, err := read()
	if err != nil {
		return fmt.Errorf("reading the list after restoring it: %w", err)
	}
	if !reflect.DeepEqual(after, before) {
		return errors.New("the list read back differs from the snapshot")
	}
	return nil
}

// writeSearchList sets the user search list with security (paths are not
// secret; nothing else goes on the command line).
func writeSearchList(l []string) error {
	return exec.Command("/usr/bin/security", append([]string{"list-keychains", "-d", "user", "-s"}, l...)...).Run()
}

func TestRestoreSearchList(t *testing.T) {
	before := []string{"/a.keychain-db", "/b.keychain-db"}
	fail := errors.New("unreadable")
	cases := []struct {
		name      string
		reads     [][]string // nil entry = read error
		wantWrite bool
		wantErr   bool
	}{
		{"unchanged", [][]string{before}, false, false},
		{"changed", [][]string{{"/a.keychain-db"}, before}, true, false},
		{"unreadable before restore", [][]string{nil, before}, true, false},
		{"restore not visible", [][]string{{"/a.keychain-db"}, {"/a.keychain-db"}}, true, true},
		{"unreadable after restore", [][]string{{"/a.keychain-db"}, nil}, true, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			i, wrote := 0, false
			read := func() ([]string, error) {
				if i >= len(c.reads) {
					t.Fatal("unexpected read")
				}
				r := c.reads[i]
				i++
				if r == nil {
					return nil, fail
				}
				return r, nil
			}
			write := func(l []string) error {
				if !reflect.DeepEqual(l, before) {
					t.Errorf("wrote %v", l)
				}
				wrote = true
				return nil
			}
			err := restoreSearchList(before, read, write)
			if wrote != c.wantWrite {
				t.Errorf("write attempted = %v, want %v", wrote, c.wantWrite)
			}
			if (err != nil) != c.wantErr {
				t.Errorf("err = %v, want error %v", err, c.wantErr)
			}
		})
	}
}
