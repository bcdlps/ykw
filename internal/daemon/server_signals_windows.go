//go:build windows

package daemon

import (
	"os"
	"os/signal"
	"syscall"
)

func NotifyServerSignals(ch chan<- os.Signal) {
	signal.Notify(ch, syscall.SIGINT, syscall.SIGTERM)
}

func HandleServerSignal(sig os.Signal) bool {
	switch sig {
	case syscall.SIGINT, syscall.SIGTERM:
		return true
	default:
		return false
	}
}
