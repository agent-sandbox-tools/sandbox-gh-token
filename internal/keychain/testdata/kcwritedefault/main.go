//go:build darwin

// kcwritedefault is a test helper (the control of the access-list test): it
// adds a generic password with the default access list (only the creating
// binary is trusted), user interaction disabled. The value comes from stdin.
// Exit 0 on success, 9 otherwise. It prints nothing.
package main

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

static int add_default(const char *path, const char *svc, const char *acct, const void *val, unsigned int n) {
	if (SecKeychainSetUserInteractionAllowed(false) != errSecSuccess) return -1;
	SecKeychainRef kc = NULL;
	OSStatus st = SecKeychainOpen(path, &kc);
	if (st != errSecSuccess) return (int)st;
	st = SecKeychainAddGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, n, val, NULL);
	CFRelease(kc);
	return (int)st;
}
*/
import "C"

import (
	"io"
	"os"
	"unsafe"
)

func main() {
	if len(os.Args) != 4 {
		os.Exit(2)
	}
	v, err := io.ReadAll(os.Stdin)
	if err != nil || len(v) == 0 {
		os.Exit(2)
	}
	p, s, a := C.CString(os.Args[1]), C.CString(os.Args[2]), C.CString(os.Args[3])
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	cv := C.CBytes(v)
	defer C.free(cv)
	if C.add_default(p, s, a, cv, C.uint(len(v))) != 0 {
		os.Exit(9)
	}
}
