package sbx

import (
	"bytes"
	"encoding/json"
	"io"
	"path/filepath"
	"unicode"
	"unicode/utf8"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/names"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// Anything that does not have the observed shape is exit 9,
// never "absent" or "no secret".

func unparsable(verb string) error {
	return exit.New(exit.Local, "sbx %s output does not have the expected shape", verb)
}

// decodeOne decodes exactly one JSON value into v.
func decodeOne(b []byte, v any) bool {
	if !utf8.Valid(b) {
		return false
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if dec.Decode(v) != nil {
		return false
	}
	var extra json.RawMessage
	return dec.Decode(&extra) == io.EOF
}

// object decodes one JSON object whose keys are unique (a duplicate key could
// let a later value erase evidence) and nothing after it.
func object(b []byte) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(b) {
		return nil, false
	}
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
	var extra json.RawMessage
	if dec.Decode(&extra) != io.EOF {
		return nil, false
	}
	return m, true
}

// jsonSpace trims JSON whitespace (RFC 8259: space, tab, CR, LF) only; any
// other leading or trailing character makes the output unparsable.
func jsonSpace(b []byte) []byte { return bytes.Trim(b, " \t\r\n") }

// objects decodes a JSON array of unique-key objects; null is not an array.
func objects(b []byte) ([]map[string]json.RawMessage, bool) {
	var items []json.RawMessage
	if t := jsonSpace(b); len(t) == 0 || t[0] != '[' || !decodeOne(t, &items) || items == nil {
		return nil, false
	}
	out := make([]map[string]json.RawMessage, 0, len(items))
	for _, it := range items {
		m, ok := object(it)
		if !ok {
			return nil, false
		}
		out = append(out, m)
	}
	return out, true
}

func str(m map[string]json.RawMessage, key string) (string, bool) {
	raw, ok := m[key]
	if !ok || bytes.Equal(jsonSpace(raw), []byte("null")) {
		return "", false
	}
	var s string
	if json.Unmarshal(raw, &s) != nil {
		return "", false
	}
	for _, r := range s { // a control character or a replaced invalid byte is no evidence
		if unicode.IsControl(r) || r == utf8.RuneError {
			return "", false
		}
	}
	return s, true
}

// plainName: non-empty, valid UTF-8, no control characters or blanks.
func plainName(s string) bool {
	if s == "" || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	return true
}

func parseList(out []byte) ([]Sandbox, error) {
	items, ok := objects(out)
	if !ok {
		return nil, unparsable("ls")
	}
	list := make([]Sandbox, 0, len(items))
	seen := map[string]bool{}
	for _, it := range items {
		name, ok1 := str(it, "name")
		id, ok2 := str(it, "id")
		status, ok3 := str(it, "status")
		if !ok1 || !ok2 || !ok3 || !plainName(name) || status == "" || seen[name] || names.BindingID(id) != nil {
			return nil, unparsable("ls")
		}
		seen[name] = true
		list = append(list, Sandbox{Name: name, ID: id, Status: status})
	}
	return list, nil
}

// parseMounts returns the host paths of an inspect object, deduplicated, in
// the order host_mounts, runtime_mounts, working_dir, effective_working_dir,
// workspace (the last only if present).
func parseMounts(out []byte, sandbox string) ([]string, error) {
	m, ok := object(out)
	if !ok {
		return nil, unparsable("inspect")
	}
	if name, ok := str(m, "name"); !ok || name != sandbox {
		return nil, unparsable("inspect")
	}
	var paths []string
	add := func(p string) bool {
		if p == "" {
			return true
		}
		if !filepath.IsAbs(p) {
			return false
		}
		for _, q := range paths {
			if q == p {
				return true
			}
		}
		paths = append(paths, p)
		return true
	}

	host, ok := objects(m["host_mounts"])
	if !ok {
		return nil, unparsable("inspect")
	}
	for _, h := range host {
		p, ok := str(h, "host_path")
		if !ok || p == "" || !add(p) {
			return nil, unparsable("inspect")
		}
	}

	// Only the empty array has been observed; the shape of an entry is unknown,
	// so any entry is exit 9 until a live probe records it.
	var rt []json.RawMessage
	if raw, ok := m["runtime_mounts"]; !ok || json.Unmarshal(raw, &rt) != nil || rt == nil || len(rt) != 0 {
		return nil, unparsable("inspect")
	}

	for _, key := range []string{"working_dir", "effective_working_dir"} {
		p, ok := str(m, key)
		if !ok || !add(p) {
			return nil, unparsable("inspect")
		}
	}
	if _, present := m["workspace"]; present {
		p, ok := str(m, "workspace")
		if !ok || !add(p) {
			return nil, unparsable("inspect")
		}
	}
	if paths == nil {
		paths = []string{}
	}
	return paths, nil
}

type secretEntry struct{ Scope, Type, Name string }

func parseSecrets(out []byte) ([]secretEntry, error) {
	m, ok := object(out)
	if !ok {
		return nil, unparsable("secret ls")
	}
	items, ok := objects(m["secrets"])
	if !ok {
		return nil, unparsable("secret ls")
	}
	// The observed envelope: custom_secrets and shadowed_services arrays and a
	// numeric env_only_count must all be present.
	for _, k := range []string{"custom_secrets", "shadowed_services"} {
		var arr []json.RawMessage
		if raw, present := m[k]; !present || json.Unmarshal(raw, &arr) != nil || arr == nil {
			return nil, unparsable("secret ls")
		}
	}
	var cnt int
	if raw, present := m["env_only_count"]; !present || json.Unmarshal(raw, &cnt) != nil {
		return nil, unparsable("secret ls")
	}
	entries := make([]secretEntry, 0, len(items))
	for _, it := range items {
		scope, ok1 := str(it, "scope")
		typ, ok2 := str(it, "type")
		name, ok3 := str(it, "name")
		if !ok1 || !ok2 || !ok3 || name == "" || typ != "service" || scope == "" {
			return nil, unparsable("secret ls")
		}
		entries = append(entries, secretEntry{scope, typ, name})
	}
	return entries, nil
}
