//go:build !windows

package daemon

import (
	"os"
	"os/signal"
	"syscall"
)

func NotifyServerSignals(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM, syscall.SIGHUP)
}

func HandleServerSignal(sig os.Signal) bool {
	switch sig {
	case syscall.SIGHUP:
		ReloadConfig("sighup")
		return false
	case syscall.SIGINT, syscall.SIGTERM:
		return true
	default:
		return false
	}
}
