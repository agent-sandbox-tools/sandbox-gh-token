//go:build darwin || linux

package ghtkn

import (
	"os"
	"syscall"
	"unsafe"

	"github.com/agent-sandbox-tools/sandbox-gh-token/internal/exit"
)

// echoOff switches the terminal's echo off for the whole of `agent unlock`
// and returns the function that restores the previous state. ghtkn writes its
// prompt before term.ReadPassword switches echo off (tty/passphrase.go:27-28),
// so without this a passphrase typed or pasted at once could be echoed by the
// terminal; the restore also repairs the terminal if ghtkn is killed while
// reading. A file that is not a terminal is exit 2.
func echoOff(f *os.File) (func(), error) {
	fd := f.Fd()
	var old syscall.Termios
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(ioctlGetTermios), uintptr(unsafe.Pointer(&old))); e != 0 {
		return nil, exit.New(exit.Usage, "%s", msgNoTerminal)
	}
	quiet := old
	quiet.Lflag &^= syscall.ECHO
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(ioctlSetTermios), uintptr(unsafe.Pointer(&quiet))); e != 0 {
		return nil, exit.New(exit.Local, "cannot switch the terminal's echo off")
	}
	return func() {
		syscall.Syscall(syscall.SYS_IOCTL, fd, uintptr(ioctlSetTermios), uintptr(unsafe.Pointer(&old)))
	}, nil
}
