package daemon

import (
	"bcdlps/ykw/internal/conf"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func WritePIDFile(pid int) error {
	dir := filepath.Dir(conf.PidFilePath)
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
	if err := os.Rename(tmpName, conf.PidFilePath); err != nil {
		_ = os.Remove(tmpName)
		return err
	}
	return nil
}

func RemovePIDFile() {
	_ = os.Remove(conf.PidFilePath)
}

func parsePIDFile() (int, bool) {
	data, err := os.ReadFile(conf.PidFilePath)
	if err != nil {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(data)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}

func ReadRunningPID() (int, bool) {
	pid, ok := parsePIDFile()
	if !ok {
		return 0, false
	}
	if !isProcessAlive(pid) {
		return pid, false
	}
	return pid, true
}
