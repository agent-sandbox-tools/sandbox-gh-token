//go:build darwin

package keychain

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

// KC_MISMATCH: a setting read back differs from the one written; KC_STILL_ALLOWED:
// user interaction is still allowed after disabling it; KC_SHAPE: a result had
// an unexpected type.
#define KC_MISMATCH 1
#define KC_STILL_ALLOWED 2
#define KC_SHAPE 3
// KC_WRONG_KEYCHAIN: a new item did not land in the keychain file (the
// framework falls back to the default keychain when the given one does not
// exist); it was deleted again.
#define KC_WRONG_KEYCHAIN 4
// KC_WRONG_KEYCHAIN_LEFT: as KC_WRONG_KEYCHAIN, but deleting it failed.
#define KC_WRONG_KEYCHAIN_LEFT 5
// kc_pin_domain sets this process's keychain preference domain to the common
// domain. The framework adds a new item to the default keychain when the given
// keychain no longer exists (SecKeychainItemCreateFromContent, also via
// SecItemAdd); with the user domain that is the login keychain. The domain is
// read back, and the common domain's default keychain is reported (path copied
// to buf, empty if none; its SecKeychainStatus bits in *status) for the caller
// to decide. The status bits are not a write-permission test: the framework
// sets "unlocked" and "writable" together for any unlocked keychain.
static int kc_pin_domain(char *buf, UInt32 cap, UInt32 *status) {
	*status = 0;
	buf[0] = 0;
	OSStatus st = SecKeychainSetPreferenceDomain(kSecPreferencesDomainCommon);
	if (st != errSecSuccess) return (int)st;
	SecPreferencesDomain d = kSecPreferencesDomainUser;
	st = SecKeychainGetPreferenceDomain(&d);
	if (st != errSecSuccess) return (int)st;
	if (d != kSecPreferencesDomainCommon) return KC_MISMATCH;
	SecKeychainRef k = NULL;
	st = SecKeychainCopyDefault(&k);
	if (st == errSecNoDefaultKeychain) return 0;
	if (st != errSecSuccess) return (int)st;
	UInt32 n = cap - 1;
	st = SecKeychainGetPath(k, &n, buf);
	if (st != errSecSuccess || n >= cap) {
		CFRelease(k);
		buf[0] = 0;
		return st != errSecSuccess ? (int)st : KC_SHAPE;
	}
	buf[n] = 0;
	SecKeychainStatus s = 0;
	st = SecKeychainGetStatus(k, &s);
	CFRelease(k);
	if (st != errSecSuccess) return (int)st;
	*status = (UInt32)s;
	return 0;
}

static void kc_set_user_domain(void) {
	SecKeychainSetPreferenceDomain(kSecPreferencesDomainUser);
}

static int kc_is_common_domain(void) {
	SecPreferencesDomain d = kSecPreferencesDomainUser;
	return SecKeychainGetPreferenceDomain(&d) == errSecSuccess && d == kSecPreferencesDomainCommon;
}

// kc_disable_interaction disables user interaction for this process and
// confirms it by reading the setting back.
static int kc_disable_interaction(void) {
	OSStatus st = SecKeychainSetUserInteractionAllowed(false);
	if (st != errSecSuccess) return (int)st;
	Boolean allowed = true;
	st = SecKeychainGetUserInteractionAllowed(&allowed);
	if (st != errSecSuccess) return (int)st;
	return allowed ? KC_STILL_ALLOWED : 0;
}

static int kc_open(const char *path, SecKeychainRef *out) {
	*out = NULL;
	return (int)SecKeychainOpen(path, out);
}

static void kc_release(SecKeychainRef kc) {
	if (kc != NULL) CFRelease(kc);
}

// kc_status reads the lock state without unlocking (interaction disabled).
static int kc_status(SecKeychainRef kc, int *unlocked) {
	SecKeychainStatus s = 0;
	OSStatus st = SecKeychainGetStatus(kc, &s);
	if (st != errSecSuccess) return (int)st;
	*unlocked = (s & kSecUnlockStateStatus) ? 1 : 0;
	return 0;
}

// kc_get copies the value into malloc'd memory (the caller zeroes and frees
// it) and zeroes the framework's copy before freeing it.
static int kc_get(SecKeychainRef kc, const char *svc, const char *acct, void **data, UInt32 *len) {
	void *d = NULL;
	UInt32 n = 0;
	*data = NULL;
	*len = 0;
	OSStatus st = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, &n, &d, NULL);
	if (st != errSecSuccess) return (int)st;
	void *c = malloc(n > 0 ? n : 1);
	if (c == NULL) {
		memset(d, 0, n);
		SecKeychainItemFreeContent(NULL, d);
		return (int)errSecAllocate;
	}
	memcpy(c, d, n);
	memset(d, 0, n);
	SecKeychainItemFreeContent(NULL, d);
	*data = c;
	*len = n;
	return 0;
}

// any_app_access is the access of `security add-generic-password -A`: the
// decrypt ACL entries get a nil application list (any application) and no
// passphrase requirement.
static OSStatus any_app_access(CFStringRef label, SecAccessRef *out) {
	SecAccessRef access = NULL;
	OSStatus st = SecAccessCreate(label, NULL, &access);
	if (st != errSecSuccess) return st;
	CFArrayRef acls = SecAccessCopyMatchingACLList(access, kSecACLAuthorizationDecrypt);
	if (acls == NULL || CFArrayGetCount(acls) == 0) {
		if (acls != NULL) CFRelease(acls);
		CFRelease(access);
		return KC_SHAPE;
	}
	for (CFIndex i = 0; i < CFArrayGetCount(acls) && st == errSecSuccess; i++) {
		SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
		CFArrayRef apps = NULL;
		CFStringRef desc = NULL;
		SecKeychainPromptSelector sel = 0;
		st = SecACLCopyContents(acl, &apps, &desc, &sel);
		if (st == errSecSuccess) {
			st = SecACLSetContents(acl, NULL, desc, sel & ~kSecKeychainPromptRequirePassphase);
		}
		if (apps != NULL) CFRelease(apps);
		if (desc != NULL) CFRelease(desc);
	}
	CFRelease(acls);
	if (st != errSecSuccess) {
		CFRelease(access);
		return st;
	}
	*out = access;
	return errSecSuccess;
}

// same_keychain compares two keychain references by path.
static int same_keychain(SecKeychainRef a, SecKeychainRef b) {
	char pa[PATH_MAX + 1], pb[PATH_MAX + 1];
	UInt32 na = PATH_MAX, nb = PATH_MAX;
	if (SecKeychainGetPath(a, &na, pa) != errSecSuccess || na > PATH_MAX) return 0;
	if (SecKeychainGetPath(b, &nb, pb) != errSecSuccess || nb > PATH_MAX) return 0;
	pa[na] = 0;
	pb[nb] = 0;
	return strcmp(pa, pb) == 0;
}

// kc_put modifies an existing item's data in place (atomic, keeps its access)
// or creates the item with the any-application access.
static int kc_put(SecKeychainRef kc, const char *svc, const char *acct, const void *val, UInt32 n) {
	SecKeychainItemRef item = NULL;
	OSStatus st = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, NULL, NULL, &item);
	if (st == errSecSuccess) {
		st = SecKeychainItemModifyAttributesAndData(item, NULL, n, val);
		CFRelease(item);
		return (int)st;
	}
	if (st != errSecItemNotFound) return (int)st;
	CFStringRef label = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
	if (label == NULL) return KC_SHAPE;
	SecAccessRef access = NULL;
	st = any_app_access(label, &access);
	CFRelease(label);
	if (st != errSecSuccess) return (int)st;
	SecKeychainAttribute attrs[3] = {
		{kSecServiceItemAttr, (UInt32)strlen(svc), (void *)svc},
		{kSecAccountItemAttr, (UInt32)strlen(acct), (void *)acct},
		{kSecLabelItemAttr, (UInt32)strlen(svc), (void *)svc},
	};
	SecKeychainAttributeList list = {3, attrs};
	item = NULL;
	st = SecKeychainItemCreateFromContent(kSecGenericPasswordItemClass, &list, n, val, kc, access, &item);
	CFRelease(access);
	if (st != errSecSuccess) {
		if (item != NULL) CFRelease(item);
		return (int)st;
	}
	if (item == NULL) return KC_SHAPE;
	// SecKeychainItemCreateFromContent adds to the default keychain if kc no
	// longer exists (Apple's SecKeychainItem.cpp: catch(...) →
	// defaultKeychainUI). Confirm where the item landed; elsewhere it is
	// deleted at once and the write fails.
	SecKeychainRef where = NULL;
	OSStatus wst = SecKeychainItemCopyKeychain(item, &where);
	int ours = (wst == errSecSuccess && where != NULL && same_keychain(where, kc));
	if (where != NULL) CFRelease(where);
	if (!ours) {
		OSStatus dst = SecKeychainItemDelete(item);
		CFRelease(item);
		return dst == errSecSuccess ? KC_WRONG_KEYCHAIN : KC_WRONG_KEYCHAIN_LEFT;
	}
	CFRelease(item);
	return 0;
}

// kc_delete reads the item's data before deleting it: the framework deletes
// items of a locked file without needing the key (observed), so the read is
// what makes the lock gate a delete too.
static int kc_delete(SecKeychainRef kc, const char *svc, const char *acct) {
	SecKeychainItemRef item = NULL;
	void *d = NULL;
	UInt32 n = 0;
	OSStatus st = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, &n, &d, &item);
	if (d != NULL) {
		memset(d, 0, n);
		SecKeychainItemFreeContent(NULL, d);
	}
	if (st != errSecSuccess) {
		if (item != NULL) CFRelease(item);
		return (int)st;
	}
	st = SecKeychainItemDelete(item);
	CFRelease(item);
	return (int)st;
}

// append_cf appends a CFString or CFData as bytes plus a NUL to *buf.
static int append_cf(CFTypeRef v, char **buf, size_t *used, size_t *cap) {
	const char *src = NULL;
	char *tmp = NULL;
	size_t n = 0;
	if (CFGetTypeID(v) == CFStringGetTypeID()) {
		CFIndex max = CFStringGetMaximumSizeForEncoding(CFStringGetLength((CFStringRef)v), kCFStringEncodingUTF8) + 1;
		tmp = malloc((size_t)max);
		if (tmp == NULL) return (int)errSecAllocate;
		if (!CFStringGetCString((CFStringRef)v, tmp, max, kCFStringEncodingUTF8)) {
			free(tmp);
			return KC_SHAPE;
		}
		src = tmp;
		n = strlen(tmp);
	} else if (CFGetTypeID(v) == CFDataGetTypeID()) {
		src = (const char *)CFDataGetBytePtr((CFDataRef)v);
		n = (size_t)CFDataGetLength((CFDataRef)v);
		if (memchr(src, 0, n) != NULL) return KC_SHAPE;
	} else {
		return KC_SHAPE;
	}
	if (*used + n + 1 > *cap) {
		size_t nc = (*cap + n + 1) * 2;
		char *nb = realloc(*buf, nc);
		if (nb == NULL) {
			free(tmp);
			return (int)errSecAllocate;
		}
		*buf = nb;
		*cap = nc;
	}
	memcpy(*buf + *used, src, n);
	(*buf)[*used + n] = 0;
	*used += n + 1;
	free(tmp);
	return 0;
}

// kc_accounts lists the accounts of service svc in kc only, as NUL-terminated
// strings in one malloc'd buffer (the caller frees it). Items whose service
// differs (a case-insensitive match) are skipped.
static int kc_accounts(SecKeychainRef kc, const char *svc, char **buf, size_t *buflen) {
	*buf = NULL;
	*buflen = 0;
	CFStringRef s = CFStringCreateWithCString(NULL, svc, kCFStringEncodingUTF8);
	if (s == NULL) return KC_SHAPE;
	const void *kcs[1] = {kc};
	CFArrayRef search = CFArrayCreate(NULL, kcs, 1, &kCFTypeArrayCallBacks);
	const void *keys[5] = {kSecClass, kSecAttrService, kSecMatchSearchList, kSecMatchLimit, kSecReturnAttributes};
	const void *vals[5] = {kSecClassGenericPassword, s, search, kSecMatchLimitAll, kCFBooleanTrue};
	CFDictionaryRef q = CFDictionaryCreate(NULL, keys, vals, 5, &kCFTypeDictionaryKeyCallBacks, &kCFTypeDictionaryValueCallBacks);
	CFTypeRef res = NULL;
	OSStatus st = SecItemCopyMatching(q, &res);
	CFRelease(q);
	CFRelease(search);
	if (st == errSecItemNotFound) {
		CFRelease(s);
		return 0;
	}
	if (st != errSecSuccess) {
		CFRelease(s);
		return (int)st;
	}
	if (res == NULL || CFGetTypeID(res) != CFArrayGetTypeID()) {
		if (res != NULL) CFRelease(res);
		CFRelease(s);
		return KC_SHAPE;
	}
	size_t used = 0, cap = 0;
	char *out = NULL;
	int rc = 0;
	for (CFIndex i = 0; i < CFArrayGetCount((CFArrayRef)res) && rc == 0; i++) {
		CFTypeRef d = CFArrayGetValueAtIndex((CFArrayRef)res, i);
		if (CFGetTypeID(d) != CFDictionaryGetTypeID()) {
			rc = KC_SHAPE;
			break;
		}
		CFTypeRef sv = CFDictionaryGetValue((CFDictionaryRef)d, kSecAttrService);
		if (sv == NULL || !CFEqual(sv, s)) continue;
		CFTypeRef a = CFDictionaryGetValue((CFDictionaryRef)d, kSecAttrAccount);
		if (a == NULL) {
			rc = KC_SHAPE;
			break;
		}
		rc = append_cf(a, &out, &used, &cap);
	}
	CFRelease(res);
	CFRelease(s);
	if (rc != 0) {
		free(out);
		return rc;
	}
	*buf = out;
	*buflen = used;
	return 0;
}

static int kc_create(const char *path, const void *pw, UInt32 n) {
	SecKeychainRef kc = NULL;
	OSStatus st = SecKeychainCreate(path, n, pw, false, NULL, &kc);
	if (kc != NULL) CFRelease(kc);
	return (int)st;
}

static int kc_unlock(SecKeychainRef kc, const void *pw, UInt32 n) {
	return (int)SecKeychainUnlock(kc, n, pw, true);
}

static int kc_delete_keychain(SecKeychainRef kc) {
	return (int)SecKeychainDelete(kc);
}

static int kc_lock(SecKeychainRef kc) {
	return (int)SecKeychainLock(kc);
}

// kc_configure: no lock on sleep, no auto-lock interval, confirmed by reading
// the settings back. "No timeout" is an interval of INT_MAX (as `security
// set-keychain-settings` without -t writes it and show-keychain-info reads it
// as "no-timeout"). SecKeychainCopySettings fills in lockOnSleep and
// lockInterval only (it leaves useLockInterval as initialised), so those two
// are checked.
static int kc_configure(SecKeychainRef kc) {
	SecKeychainSettings s = {SEC_KEYCHAIN_SETTINGS_VERS1, false, false, INT_MAX};
	OSStatus st = SecKeychainSetSettings(kc, &s);
	if (st != errSecSuccess) return (int)st;
	SecKeychainSettings g = {SEC_KEYCHAIN_SETTINGS_VERS1, true, true, 0};
	st = SecKeychainCopySettings(kc, &g);
	if (st != errSecSuccess) return (int)st;
	if (g.lockOnSleep || g.lockInterval != INT_MAX) return KC_MISMATCH;
	return 0;
}

*/
import "C"

import (
	"unsafe"
)

// OSStatus values this package distinguishes.
const (
	errSecAuthFailed            = -25293
	errSecNoSuchKeychain        = -25294
	errSecDuplicateKeychain     = -25296
	errSecItemNotFound          = -25300
	errSecInteractionNotAllowed = -25308

	kcMismatch          = C.KC_MISMATCH
	kcStillAllowed      = C.KC_STILL_ALLOWED
	kcWrongKeychain     = C.KC_WRONG_KEYCHAIN
	kcWrongKeychainLeft = C.KC_WRONG_KEYCHAIN_LEFT
)

type ref = C.SecKeychainRef

func cDisableInteraction() int { return int(C.kc_disable_interaction()) }

// cPinDomain pins the common preference domain and returns the path of its
// default keychain ("" if none) and that keychain's status bits.
func cPinDomain() (string, uint32, int) {
	buf := (*C.char)(C.calloc(1, 1025))
	defer C.free(unsafe.Pointer(buf))
	var status C.UInt32
	rc := C.kc_pin_domain(buf, 1025, &status)
	return C.GoString(buf), uint32(status), int(rc)
}

// cSetUserDomain and cIsCommonDomain are for tests.
func cSetUserDomain()       { C.kc_set_user_domain() }
func cIsCommonDomain() bool { return C.kc_is_common_domain() == 1 }

func cOpen(path string) (ref, int) {
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	var kc ref
	rc := C.kc_open(p, &kc)
	return kc, int(rc)
}

func cRelease(kc ref) { C.kc_release(kc) }

func cStatus(kc ref) (unlocked bool, rc int) {
	var u C.int
	r := C.kc_status(kc, &u)
	return u == 1, int(r)
}

// cBytes copies b into C memory; free it with cFree, which zeroes it first.
func cBytes(b []byte) (unsafe.Pointer, C.UInt32) {
	if len(b) == 0 {
		return C.calloc(1, 1), 0
	}
	return C.CBytes(b), C.UInt32(len(b))
}

func cFree(p unsafe.Pointer, n C.UInt32) {
	if p == nil {
		return
	}
	C.memset(p, 0, C.size_t(n))
	C.free(p)
}

func cGet(kc ref, service, account string) ([]byte, int) {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	var data unsafe.Pointer
	var n C.UInt32
	rc := C.kc_get(kc, s, a, &data, &n)
	if rc != 0 {
		return nil, int(rc)
	}
	v := C.GoBytes(data, C.int(n))
	cFree(data, n)
	return v, 0
}

func cPut(kc ref, service, account string, value []byte) int {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	v, n := cBytes(value)
	defer cFree(v, n)
	return int(C.kc_put(kc, s, a, v, n))
}

func cDelete(kc ref, service, account string) int {
	s, a := C.CString(service), C.CString(account)
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	return int(C.kc_delete(kc, s, a))
}

func cAccounts(kc ref, service string) ([]string, int) {
	s := C.CString(service)
	defer C.free(unsafe.Pointer(s))
	var buf *C.char
	var n C.size_t
	rc := C.kc_accounts(kc, s, &buf, &n)
	if rc != 0 {
		return nil, int(rc)
	}
	if buf == nil {
		return nil, 0
	}
	defer C.free(unsafe.Pointer(buf))
	raw := C.GoBytes(unsafe.Pointer(buf), C.int(n))
	var out []string
	start := 0
	for i, c := range raw {
		if c == 0 {
			out = append(out, string(raw[start:i]))
			start = i + 1
		}
	}
	return out, 0
}

func cCreate(path string, password []byte) int {
	p := C.CString(path)
	defer C.free(unsafe.Pointer(p))
	v, n := cBytes(password)
	defer cFree(v, n)
	return int(C.kc_create(p, v, n))
}

func cUnlock(kc ref, password []byte) int {
	v, n := cBytes(password)
	defer cFree(v, n)
	return int(C.kc_unlock(kc, v, n))
}

func cLock(kc ref) int { return int(C.kc_lock(kc)) }

func cDeleteKeychain(kc ref) int { return int(C.kc_delete_keychain(kc)) }

func cConfigure(kc ref) int { return int(C.kc_configure(kc)) }
