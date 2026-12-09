//go:build windows

package main

import (
	"os"
	"syscall"
	"unsafe"
)

var (
	kernel32           = syscall.NewLazyDLL("kernel32.dll")
	procGetConsoleMode = kernel32.NewProc("GetConsoleMode")
	procSetConsoleMode = kernel32.NewProc("SetConsoleMode")
)

const enableEchoInput = 0x0004

func setTerminalEcho(f *os.File, enable bool) (func(), bool) {
	h := syscall.Handle(f.Fd())
	var mode uint32
	r1, _, _ := procGetConsoleMode.Call(uintptr(h), uintptr(unsafe.Pointer(&mode)))
	if r1 == 0 {
		return func() {}, false
	}
	next := mode
	if enable {
		next |= enableEchoInput
	} else {
		next &^= enableEchoInput
	}
	r2, _, _ := procSetConsoleMode.Call(uintptr(h), uintptr(next))
	if r2 == 0 {
		return func() {}, false
	}
	return func() {
		_, _, _ = procSetConsoleMode.Call(uintptr(h), uintptr(mode))
	}, true
}
