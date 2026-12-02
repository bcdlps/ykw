//go:build windows

package daemon

import (
	"errors"
	"fmt"
)

var errDaemonUnsupported = errors.New("background daemon mode (-start/-stop/-restart) is not supported on Windows; use -server")

func StartDaemon() error {
	return errDaemonUnsupported
}

func StopDaemon() error {
	return errDaemonUnsupported
}

func RestartDaemon() error {
	return errDaemonUnsupported
}

func PrintDaemonStatus() {
	if pid, running := ReadRunningPID(); running {
		fmt.Printf("running (pid=%d)\n", pid)
		return
	}
	fmt.Println("not running")
}
