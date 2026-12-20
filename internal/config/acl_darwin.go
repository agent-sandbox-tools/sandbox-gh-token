//go:build darwin

package config

/*
#include <sys/types.h>
#include <sys/acl.h>
#include <stdlib.h>
*/
import "C"

import (
	"errors"
	"os"
	"syscall"
	"unsafe"
)

// aclSource is the ACL API of libc: load, entry and free wrap one call
// each; grant wraps the calls that read the current entry (its tag type, its
// permission set, and one acl_get_perm_np per write-like right until one is
// set). Tests wrap it to observe the iteration and to inject errors.
type aclSource interface {
	// load reads the extended ACL of a path, not following a final symlink
	// (acl_get_link_np with ACL_TYPE_EXTENDED).
	load(path string) error
	// entry moves to the first or the next entry (acl_get_entry).
	entry(first bool) error
	// grant reports whether the current entry allows and whether it carries
	// a write-like right (acl_get_tag_type, acl_get_permset, acl_get_perm_np).
	grant() (allow, write bool, err error)
	// free releases what load returned.
	free()
}

var newACLSource = func() aclSource { return &nativeACL{} }

// errNoErrno stands for a failed call that set no errno.
var errNoErrno = errors.New("ACL call failed without errno")

func callErr(err error) error {
	if err == nil {
		return errNoErrno
	}
	return err
}

type nativeACL struct {
	acl C.acl_t
	cur C.acl_entry_t
}

func (n *nativeACL) load(path string) error {
	cp := C.CString(path)
	defer C.free(unsafe.Pointer(cp))
	a, err := C.acl_get_link_np(cp, C.ACL_TYPE_EXTENDED)
	if a == nil {
		return callErr(err)
	}
	n.acl = a
	return nil
}

func (n *nativeACL) entry(first bool) error {
	id := C.int(C.ACL_NEXT_ENTRY)
	if first {
		id = C.ACL_FIRST_ENTRY
	}
	if r, err := C.acl_get_entry(n.acl, id, &n.cur); r != 0 {
		return callErr(err)
	}
	return nil
}

// writeRights are the rights that let a principal change the object, its
// attributes, its ACL or owner, or a directory's entries.
var writeRights = []C.acl_perm_t{
	C.ACL_WRITE_DATA, C.ACL_APPEND_DATA, C.ACL_DELETE, C.ACL_DELETE_CHILD,
	C.ACL_WRITE_ATTRIBUTES, C.ACL_WRITE_EXTATTRIBUTES, C.ACL_WRITE_SECURITY, C.ACL_CHANGE_OWNER,
}

func (n *nativeACL) grant() (bool, bool, error) {
	var tag C.acl_tag_t
	if r, err := C.acl_get_tag_type(n.cur, &tag); r != 0 {
		return false, false, callErr(err)
	}
	switch tag {
	case C.ACL_EXTENDED_DENY:
		return false, false, nil
	case C.ACL_EXTENDED_ALLOW:
	default:
		return false, false, errors.New("ACL entry of an unknown type")
	}
	var ps C.acl_permset_t
	if r, err := C.acl_get_permset(n.cur, &ps); r != 0 {
		return false, false, callErr(err)
	}
	for _, p := range writeRights {
		switch r, err := C.acl_get_perm_np(ps, p); r {
		case 0:
		case 1:
			return true, true, nil
		default:
			return false, false, callErr(err)
		}
	}
	return true, false, nil
}

func (n *nativeACL) free() {
	if n.acl != nil {
		C.acl_free(unsafe.Pointer(n.acl))
		n.acl = nil
	}
}

// aclGrantsWrite reports whether p (a final symlink not followed) carries an
// allow ACL entry with a write-like right. Deny entries (the default on home
// directories) do not count. An ACL that cannot be read in full is an error,
// never a pass (S-6). acl_get_link_np reports ENOENT for an existing path
// without an extended ACL; acl_get_entry ends the list with -1 and EINVAL
// once at least one entry was read.
func aclGrantsWrite(p string) (bool, error) {
	s := newACLSource()
	if err := s.load(p); err != nil {
		if errors.Is(err, syscall.ENOENT) {
			if _, serr := os.Lstat(p); serr == nil {
				return false, nil
			}
		}
		return false, err
	}
	defer s.free()
	for first := true; ; first = false {
		if err := s.entry(first); err != nil {
			if !first && errors.Is(err, syscall.EINVAL) {
				return false, nil
			}
			return false, err
		}
		allow, write, err := s.grant()
		if err != nil {
			return false, err
		}
		if allow && write {
			return true, nil
		}
	}
}
