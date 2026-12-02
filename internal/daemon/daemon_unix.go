//go:build !windows

package daemon

import (
	"bcdlps/ykw/internal/conf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

func StartDaemon() error {
	if pid, running := ReadRunningPID(); running {
		return fmt.Errorf("already running (pid=%d)", pid)
	}
	RemovePIDFile()

	if err := os.MkdirAll(filepath.Dir(conf.PidFilePath), 0755); err != nil {
		return fmt.Errorf("mkdir pid dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(conf.LogFilePath), 0755); err != nil {
		return fmt.Errorf("mkdir log dir: %w", err)
	}

	logFile, err := os.OpenFile(conf.LogFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}

	exe, err := os.Executable()
	if err != nil {
		_ = logFile.Close()
		return fmt.Errorf("find executable: %w", err)
	}

	args := []string{"-server"}
	if conf.Debug {
		args = append(args, "-debug")
	}

	cmd := exec.Command(exe, args...)
	cmd.Stdout = logFile
	cmd.Stderr = logFile
	cmd.Stdin = nil
	cmd.SysProcAttr = &syscall.SysProcAttr{
		Setsid: true,
	}

	if err := cmd.Start(); err != nil {
		_ = logFile.Close()
		return fmt.Errorf("start background process: %w", err)
	}
	_ = logFile.Close()

	if err := WritePIDFile(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		return fmt.Errorf("write pid file: %w", err)
	}

	time.Sleep(200 * time.Millisecond)
	if !isProcessAlive(cmd.Process.Pid) {
		RemovePIDFile()
		return fmt.Errorf("exited right away; check %s", conf.LogFilePath)
	}

	fmt.Printf("started (pid=%d), logs: %s\n", cmd.Process.Pid, conf.LogFilePath)
	return nil
}

func StopDaemon() error {
	pid, running := ReadRunningPID()
	if !running {
		RemovePIDFile()
		fmt.Println("not running")
		return nil
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		RemovePIDFile()
		return fmt.Errorf("find process %d: %w", pid, err)
	}

	if err := proc.Signal(syscall.SIGTERM); err != nil {
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			RemovePIDFile()
			fmt.Println("already exited, cleaned stale pid file")
			return nil
		}
		return fmt.Errorf("send SIGTERM: %w", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if !isProcessAlive(pid) {
			RemovePIDFile()
			fmt.Printf("stopped (pid=%d)\n", pid)
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}

	return fmt.Errorf("timed out waiting for pid %d to exit", pid)
}

func RestartDaemon() error {
	if err := StopDaemon(); err != nil {
		return err
	}
	return StartDaemon()
}

func PrintDaemonStatus() {
	pid, running := ReadRunningPID()
	if running {
		fmt.Printf("running (pid=%d), logs: %s\n", pid, conf.LogFilePath)
		return
	}

	RemovePIDFile()
	fmt.Println("not running")
}
