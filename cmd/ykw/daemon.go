//go:build !windows

package main

import (
	"bcdlps/ykw/internal/conf"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
)

func startDaemon() error {
	if pid, running := readRunningPID(); running {
		return fmt.Errorf("already running (pid=%d)", pid)
	}
	removePIDFile()

	if err := os.MkdirAll(filepath.Dir(pidFilePath), 0755); err != nil {
		return fmt.Errorf("mkdir pid dir: %w", err)
	}
	if err := os.MkdirAll(filepath.Dir(logFilePath), 0755); err != nil {
		return fmt.Errorf("mkdir log dir: %w", err)
	}

	logFile, err := os.OpenFile(logFilePath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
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
		args = append(args, "--debug")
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

	if err := writePIDFile(cmd.Process.Pid); err != nil {
		_ = cmd.Process.Kill()
		return fmt.Errorf("write pid file: %w", err)
	}

	time.Sleep(200 * time.Millisecond)
	if !isProcessAlive(cmd.Process.Pid) {
		removePIDFile()
		return fmt.Errorf("exited right away; check %s", logFilePath)
	}

	fmt.Printf("started (pid=%d), logs: %s\n", cmd.Process.Pid, logFilePath)
	return nil
}

func stopDaemon() error {
	pid, running := readRunningPID()
	if !running {
		removePIDFile()
		fmt.Println("not running")
		return nil
	}

	proc, err := os.FindProcess(pid)
	if err != nil {
		removePIDFile()
		return fmt.Errorf("find process %d: %w", pid, err)
	}

	if err := proc.Signal(syscall.SIGTERM); err != nil {
		if errors.Is(err, os.ErrProcessDone) || errors.Is(err, syscall.ESRCH) {
			removePIDFile()
			fmt.Println("already exited, cleaned stale pid file")
			return nil
		}
		return fmt.Errorf("send SIGTERM: %w", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		if !isProcessAlive(pid) {
			removePIDFile()
			fmt.Printf("stopped (pid=%d)\n", pid)
			return nil
		}
		time.Sleep(150 * time.Millisecond)
	}

	return fmt.Errorf("timed out waiting for pid %d to exit", pid)
}

func restartDaemon() error {
	if err := stopDaemon(); err != nil {
		return err
	}
	return startDaemon()
}

func printDaemonStatus() {
	pid, running := readRunningPID()
	if running {
		fmt.Printf("running (pid=%d), logs: %s\n", pid, logFilePath)
		return
	}

	removePIDFile()
	fmt.Println("not running")
}

func writePIDFile(pid int) error {
	dir := filepath.Dir(pidFilePath)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	tmpFile, err := os.CreateTemp(dir, ".ykw.pid.*")
	if err != nil {
		return err
	}
	tmpName := tmpFile.Name()

	if _, err := tmpFile.WriteString(strconv.Itoa(pid) + "\n"); err != nil {
		_ = tmpFile.Close()
		_ = os.Remove(tmpName)
		return err
	}
	if err := tmpFile.Close(); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, pidFilePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func removePIDFile() {
	_ = os.Remove(pidFilePath)
}

func readRunningPID() (int, bool) {
	data, err := os.ReadFile(pidFilePath)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	if !isProcessAlive(pid) {
		return pid, false
	}
	return pid, true
}

func isProcessAlive(pid int) bool {
	if pid <= 0 {
		return false
	}
	proc, err := os.FindProcess(pid)
	if err != nil {
		return false
	}
	err = proc.Signal(syscall.Signal(0))
	return err == nil || errors.Is(err, syscall.EPERM)
}
