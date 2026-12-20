//go:build testhooks

// Package hooks reads <executable>.testhooks.json (testhooks builds only); the
// environment is never consulted.
package hooks

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"time"
	"unicode/utf8"
)

type file struct {
	Faults    []*string
	PauseDir  *string
	Overrides map[string]*string
}

func die(msg string) {
	fmt.Fprintln(os.Stderr, "sandbox-gh-token: test hooks file: "+msg)
	os.Exit(9)
}

func load() file {
	var h file
	exe, err := os.Executable()
	if err != nil {
		die("cannot locate executable")
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	} else {
		die("cannot resolve executable")
	}
	b, err := os.ReadFile(exe + ".testhooks.json")
	if errors.Is(err, fs.ErrNotExist) {
		return h
	}
	if err != nil {
		die("unreadable")
	}
	h, ok := parse(b)
	if !ok {
		die("malformed")
	}
	return h
}

// parse reads the hooks file strictly: one JSON object with only the keys
// faults, pause_dir and overrides (exact case), no duplicate key at any level,
// no null, every key and value valid Unicode text (a raw invalid UTF-8 byte or
// a lone surrogate escape would otherwise become U+FFFD), nothing after the
// object.
func parse(b []byte) (file, bool) {
	var h file
	if !utf8.Valid(b) {
		return h, false
	}
	top, ok := uniqueObject(b)
	if !ok || loneSurrogate(b) {
		return h, false
	}
	for k, v := range top {
		switch k {
		case "faults":
			var items []json.RawMessage
			if json.Unmarshal(v, &items) != nil || items == nil {
				return h, false
			}
			h.Faults = []*string{}
			for _, it := range items {
				s, ok := str(it)
				if !ok {
					return h, false
				}
				h.Faults = append(h.Faults, s)
			}
		case "pause_dir":
			s, ok := str(v)
			if !ok {
				return h, false
			}
			h.PauseDir = s
		case "overrides":
			m, ok := uniqueObject(v)
			if !ok {
				return h, false
			}
			h.Overrides = map[string]*string{}
			for mk, mv := range m {
				s, ok := str(mv)
				if !ok {
					return h, false
				}
				h.Overrides[mk] = s
			}
		default:
			return h, false
		}
	}
	if h.PauseDir == nil {
		h.PauseDir = new(string)
	}
	return h, true
}

// uniqueObject decodes one JSON object whose keys are unique, and nothing
// after it.
func uniqueObject(b []byte) (map[string]json.RawMessage, bool) {
	dec := json.NewDecoder(bytes.NewReader(b))
	if t, err := dec.Token(); err != nil || t != json.Delim('{') {
		return nil, false
	}
	m := map[string]json.RawMessage{}
	for dec.More() {
		t, err := dec.Token()
		k, isStr := t.(string)
		if err != nil || !isStr {
			return nil, false
		}
		if _, dup := m[k]; dup {
			return nil, false
		}
		var v json.RawMessage
		if dec.Decode(&v) != nil {
			return nil, false
		}
		m[k] = v
	}
	if t, err := dec.Token(); err != nil || t != json.Delim('}') {
		return nil, false
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, false
	}
	return m, true
}

// str decodes a JSON string (not null).
func str(raw json.RawMessage) (*string, bool) {
	var s *string
	if json.Unmarshal(raw, &s) != nil || s == nil {
		return nil, false
	}
	return s, true
}

// loneSurrogate reports whether b, a well-formed JSON text, holds a \u escape
// of a surrogate that is not part of a high-low pair; encoding/json would
// decode it to U+FFFD. Outside strings JSON has no backslash, and every escape
// is skipped as a whole, so "\\u" (an escaped backslash) is not mistaken.
func loneSurrogate(b []byte) bool {
	hex := func(i int) (rune, bool) {
		if i+6 > len(b) || b[i] != '\\' || b[i+1] != 'u' {
			return 0, false
		}
		v, err := strconv.ParseUint(string(b[i+2:i+6]), 16, 16)
		return rune(v), err == nil
	}
	for i := 0; i < len(b); i++ {
		if b[i] != '\\' {
			continue
		}
		r, ok := hex(i)
		if !ok {
			i++ // a two-byte escape such as \\ or \"
			continue
		}
		switch {
		case r >= 0xD800 && r <= 0xDBFF:
			lo, ok := hex(i + 6)
			if !ok || lo < 0xDC00 || lo > 0xDFFF {
				return true
			}
			i += 11
		case r >= 0xDC00 && r <= 0xDFFF:
			return true
		default:
			i += 5
		}
	}
	return false
}

// Fault exits 137 if point is listed in the hooks file.
func Fault(point string) {
	for _, p := range load().Faults {
		if *p == point {
			os.Exit(137)
		}
	}
}

// Pause blocks until <pause_dir>/<point>.go exists; no-op without pause_dir.
// On entry it creates <pause_dir>/<point>.reached, so a test knows the
// process is inside the window.
func Pause(point string) {
	pd := load().PauseDir
	if pd == nil || *pd == "" {
		return
	}
	dir := *pd
	if f, err := os.OpenFile(filepath.Join(dir, point+".reached"), os.O_WRONLY|os.O_CREATE, 0o600); err == nil {
		f.Close()
	}
	path := filepath.Join(dir, point+".go")
	for {
		if _, err := os.Stat(path); err == nil {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// Override returns the hooks file's override for key.
func Override(key string) (string, bool) {
	v, ok := load().Overrides[key]
	if !ok {
		return "", false
	}
	return *v, true
}
