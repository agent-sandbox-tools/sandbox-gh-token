//go:build darwin

// kcrawprobe is a test helper for the gate test's diagnostic: a low-level probe
// outside the production guard (it never goes through keychain.File), built
// as a separate binary. User interaction is disabled before any other
// Security framework call; it never changes an access list. It prints no
// item value.
//
//	kcrawprobe read <path> <service> <account>
//	    prints "status <OSStatus>" of reading the item's data
//	kcrawprobe partitions <path> <service> <account>
//	    prints "partition <entry>" for each entry of the item's partition-ID
//	    access-list entries, "no-partition" if it has none, or
//	    "error <what> <OSStatus>"
//
// Exit 0 when it ran, 2 on a usage error or if interaction cannot be disabled.
package main

/*
#cgo CFLAGS: -Wno-deprecated-declarations
#cgo LDFLAGS: -framework Security -framework CoreFoundation
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <Security/Security.h>

static void raw_flush(void) { fflush(stdout); }

static int raw_disable(void) {
	return SecKeychainSetUserInteractionAllowed(false) == errSecSuccess ? 0 : -1;
}

static int raw_read(const char *path, const char *svc, const char *acct) {
	SecKeychainRef kc = NULL;
	OSStatus st = SecKeychainOpen(path, &kc);
	if (st != errSecSuccess) return (int)st;
	UInt32 n = 0;
	void *d = NULL;
	st = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, &n, &d, NULL);
	if (d) {
		memset(d, 0, n);
		SecKeychainItemFreeContent(NULL, d);
	}
	CFRelease(kc);
	return (int)st;
}

// print_partitions decodes a partition-ID entry's description: the hex of an
// XML property list {Partitions: [...]}.
static void print_partitions(CFStringRef desc) {
	char buf[8192] = "";
	if (!desc || !CFStringGetCString(desc, buf, sizeof buf, kCFStringEncodingUTF8)) {
		printf("partition <undecodable>\n");
		return;
	}
	size_t n = strlen(buf);
	if (n == 0 || n % 2 != 0) {
		printf("partition <undecodable>\n");
		return;
	}
	UInt8 *bytes = malloc(n / 2);
	for (size_t i = 0; i < n / 2; i++) {
		unsigned int v = 0;
		if (sscanf(buf + 2 * i, "%2x", &v) != 1) {
			free(bytes);
			printf("partition <undecodable>\n");
			return;
		}
		bytes[i] = (UInt8)v;
	}
	CFDataRef data = CFDataCreate(NULL, bytes, n / 2);
	free(bytes);
	CFPropertyListRef pl = CFPropertyListCreateWithData(NULL, data, 0, NULL, NULL);
	CFRelease(data);
	if (!pl || CFGetTypeID(pl) != CFDictionaryGetTypeID()) {
		if (pl) CFRelease(pl);
		printf("partition <undecodable>\n");
		return;
	}
	CFArrayRef parts = CFDictionaryGetValue(pl, CFSTR("Partitions"));
	if (!parts || CFGetTypeID(parts) != CFArrayGetTypeID()) {
		CFRelease(pl);
		printf("partition <undecodable>\n");
		return;
	}
	for (CFIndex i = 0; i < CFArrayGetCount(parts); i++) {
		char p[512] = "";
		CFStringRef s = CFArrayGetValueAtIndex(parts, i);
		if (CFGetTypeID(s) == CFStringGetTypeID() && CFStringGetCString(s, p, sizeof p, kCFStringEncodingUTF8)) {
			printf("partition %s\n", p);
		} else {
			printf("partition <undecodable>\n");
		}
	}
	CFRelease(pl);
}

static void raw_partitions(const char *path, const char *svc, const char *acct) {
	SecKeychainRef kc = NULL;
	OSStatus st = SecKeychainOpen(path, &kc);
	if (st != errSecSuccess) { printf("error open %d\n", (int)st); return; }
	SecKeychainItemRef item = NULL;
	st = SecKeychainFindGenericPassword(kc, (UInt32)strlen(svc), svc, (UInt32)strlen(acct), acct, NULL, NULL, &item);
	CFRelease(kc);
	if (st != errSecSuccess) { printf("error find %d\n", (int)st); return; }
	SecAccessRef access = NULL;
	st = SecKeychainItemCopyAccess(item, &access);
	CFRelease(item);
	if (st != errSecSuccess) { printf("error copy-access %d\n", (int)st); return; }
	CFArrayRef acls = NULL;
	st = SecAccessCopyACLList(access, &acls);
	CFRelease(access);
	if (st != errSecSuccess || !acls) { printf("error copy-acl-list %d\n", (int)st); return; }
	int found = 0;
	for (CFIndex i = 0; i < CFArrayGetCount(acls); i++) {
		SecACLRef acl = (SecACLRef)CFArrayGetValueAtIndex(acls, i);
		CFArrayRef auths = SecACLCopyAuthorizations(acl);
		int isPartition = 0;
		for (CFIndex j = 0; auths && j < CFArrayGetCount(auths); j++) {
			if (CFEqual(CFArrayGetValueAtIndex(auths, j), kSecACLAuthorizationPartitionID)) isPartition = 1;
		}
		if (auths) CFRelease(auths);
		if (!isPartition) continue;
		found = 1;
		CFArrayRef apps = NULL;
		CFStringRef desc = NULL;
		SecKeychainPromptSelector sel = 0;
		st = SecACLCopyContents(acl, &apps, &desc, &sel);
		if (st != errSecSuccess) { printf("error copy-contents %d\n", (int)st); continue; }
		print_partitions(desc);
		if (apps) CFRelease(apps);
		if (desc) CFRelease(desc);
	}
	CFRelease(acls);
	if (!found) printf("no-partition\n");
}
*/
import "C"

import (
	"fmt"
	"os"
	"unsafe"
)

func main() {
	if len(os.Args) != 5 {
		os.Exit(2)
	}
	if C.raw_disable() != 0 {
		os.Exit(2)
	}
	p, s, a := C.CString(os.Args[2]), C.CString(os.Args[3]), C.CString(os.Args[4])
	defer C.free(unsafe.Pointer(p))
	defer C.free(unsafe.Pointer(s))
	defer C.free(unsafe.Pointer(a))
	switch os.Args[1] {
	case "read":
		fmt.Printf("status %d\n", int(C.raw_read(p, s, a)))
	case "partitions":
		C.raw_partitions(p, s, a)
		C.raw_flush()
	default:
		os.Exit(2)
	}
}
