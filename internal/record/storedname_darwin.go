//go:build darwin

package record

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"unsafe"
)

const maxPathLen = 1024 // MAXPATHLEN, the buffer size F_GETPATH requires

// storedName returns the name under which the open file f is stored, from
// fcntl(F_GETPATH): on a case-insensitive volume this is the name in the
// directory, not the spelling that was used to open it.
func storedName(f *os.File, _, _ string) (string, error) {
	var buf [maxPathLen]byte
	_, _, e := syscall.Syscall(syscall.SYS_FCNTL, f.Fd(), syscall.F_GETPATH, uintptr(unsafe.Pointer(&buf[0])))
	runtime.KeepAlive(f)
	if e != 0 {
		return "", e
	}
	n := bytes.IndexByte(buf[:], 0)
	if n <= 0 {
		return "", syscall.EINVAL
	}
	return filepath.Base(string(buf[:n])), nil
}
