package daemon

import (
	"bcdlps/ykw/internal/conf"
	"fmt"
	"log/slog"
)

func ReloadConfig(source string) {
	if err := conf.Reload(); err != nil {
		slog.Error("reload config failed", "source", source, "err", err)
		fmt.Printf("reload failed: %v\n", err)
		return
	}
	slog.Info("config reloaded", "source", source)
	fmt.Println("config reloaded")
}

func RunReloadCLI() error {
	if pid, running := ReadRunningPID(); running {
		if err := SignalReloadProcess(pid); err != nil {
			return err
		}
		fmt.Printf("sent SIGHUP to running process (pid=%d)\n", pid)
		return nil
	}

	ReloadConfig("cli")
	return nil
}
