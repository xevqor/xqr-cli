//go:build !linux && !darwin && !windows

package main

import "os"

func setTerminalEcho(_ *os.File, _ bool) (func(), bool) {
	return func() {}, false
}
