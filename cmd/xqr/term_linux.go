//go:build linux

package main

import (
	"os"
	"syscall"
	"unsafe"
)

func setTerminalEcho(f *os.File, enable bool) (func(), bool) {
	fd := f.Fd()
	var orig syscall.Termios
	if _, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCGETS, uintptr(unsafe.Pointer(&orig)), 0, 0, 0); errno != 0 {
		return func() {}, false
	}
	next := orig
	if enable {
		next.Lflag |= syscall.ECHO
	} else {
		next.Lflag &^= syscall.ECHO
	}
	if _, _, errno := syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&next)), 0, 0, 0); errno != 0 {
		return func() {}, false
	}
	return func() {
		_, _, _ = syscall.Syscall6(syscall.SYS_IOCTL, fd, syscall.TCSETS, uintptr(unsafe.Pointer(&orig)), 0, 0, 0)
	}, true
}
