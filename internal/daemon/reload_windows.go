//go:build windows

package daemon

import "errors"

func SignalReloadProcess(pid int) error {
	_ = pid
	return errors.New("SIGHUP is not supported on Windows")
}
