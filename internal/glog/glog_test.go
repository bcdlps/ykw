package glog

import (
	"bcdlps/ykw/internal/conf"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestAsyncWriterWriteSyncClose(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "logs", "app.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   logPath,
		BufferSize: 16,
		MaxSizeMB:  10,
		MaxBackups: 3,
	})
	if err != nil {
		t.Fatalf("NewAsyncWriter failed: %v", err)
	}

	if n, err := aw.Write([]byte("first line\n")); err != nil || n != len("first line\n") {
		t.Fatalf("Write first line got (%d, %v), want (%d, nil)", n, err, len("first line\n"))
	}
	if n, err := aw.Write([]byte("second line\n")); err != nil || n != len("second line\n") {
		t.Fatalf("Write second line got (%d, %v), want (%d, nil)", n, err, len("second line\n"))
	}

	if err := aw.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	if _, err := aw.Write([]byte("after close\n")); !errors.Is(err, ErrClosed) {
		t.Fatalf("Write after Close got %v, want ErrClosed", err)
	}
	if err := aw.Sync(); !errors.Is(err, ErrClosed) {
		t.Fatalf("Sync after Close got %v, want ErrClosed", err)
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}
	want := "first line\nsecond line\n"
	if string(content) != want {
		t.Fatalf("log content got %q, want %q", string(content), want)
	}
}

func TestAsyncWriterSizeRotationAndCleanup(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   logPath,
		BufferSize: 32,
		MaxSizeMB:  0,
		MaxBackups: 2,
	})
	if err != nil {
		t.Fatalf("NewAsyncWriter failed: %v", err)
	}
	aw.maxSize = 50

	payload := strings.Repeat("a", 30) + "\n"
	for i := range 5 {
		if _, err := aw.Write([]byte(payload)); err != nil {
			t.Fatalf("Write #%d failed: %v", i, err)
		}
		time.Sleep(time.Millisecond)
	}

	if err := aw.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir failed: %v", err)
	}

	var backups []string
	for _, entry := range entries {
		if entry.Name() == "app.log" {
			continue
		}
		if strings.HasPrefix(entry.Name(), "app.log.") {
			backups = append(backups, entry.Name())
		}
	}

	if len(backups) > 2 {
		t.Fatalf("backup count got %d (%v), want at most 2", len(backups), backups)
	}
	if len(backups) == 0 {
		t.Fatalf("expected rotated backup files, got none")
	}
}

func TestAsyncWriterDateRotation(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   logPath,
		BufferSize: 16,
		MaxSizeMB:  10,
		MaxBackups: 3,
	})
	if err != nil {
		t.Fatalf("NewAsyncWriter failed: %v", err)
	}

	if _, err := aw.Write([]byte("yesterday log\n")); err != nil {
		t.Fatalf("Write initial log failed: %v", err)
	}
	if err := aw.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	aw.ch <- writeRequest{sync: make(chan error, 1)}
	oldDate := time.Now().AddDate(0, 0, -1).Format(time.DateOnly)
	aw.currentDate = oldDate

	if _, err := aw.Write([]byte("today log\n")); err != nil {
		t.Fatalf("Write today log failed: %v", err)
	}
	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	rotatedPath := logPath + "." + oldDate
	rotatedContent, err := os.ReadFile(rotatedPath)
	if err != nil {
		t.Fatalf("ReadFile rotated %s failed: %v", rotatedPath, err)
	}
	if string(rotatedContent) != "yesterday log\n" {
		t.Fatalf("rotated content got %q, want %q", string(rotatedContent), "yesterday log\n")
	}

	currentContent, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile current %s failed: %v", logPath, err)
	}
	if string(currentContent) != "today log\n" {
		t.Fatalf("current content got %q, want %q", string(currentContent), "today log\n")
	}
}

func TestSetupLoggerJSONHandler(t *testing.T) {
	origDebug := conf.Debug
	conf.Debug = false
	defer func() { conf.Debug = origDebug }()

	logPath := filepath.Join(t.TempDir(), "slog.json.log")
	logger, aw, err := SetupLogger(conf.GLog{
		FilePath:   logPath,
		Level:      slog.LevelInfo,
		BufferSize: 16,
		MaxSizeMB:  10,
		MaxBackups: 2,
	})
	if err != nil {
		t.Fatalf("SetupLogger failed: %v", err)
	}
	if aw == nil {
		t.Fatalf("expected non-nil AsyncWriter")
	}

	logger.Debug("ignored debug message")
	logger.Info("service started", "port", 8080)

	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected 1 log line, got %d: %q", len(lines), string(raw))
	}

	var parsed map[string]any
	if err := json.Unmarshal([]byte(lines[0]), &parsed); err != nil {
		t.Fatalf("unmarshal log line failed: %v", err)
	}
	if parsed["msg"] != "service started" {
		t.Fatalf("msg got %v, want %q", parsed["msg"], "service started")
	}
}

func TestNewAsyncWriterInvalidPath(t *testing.T) {
	dir := t.TempDir()
	blockingFile := filepath.Join(dir, "not-a-dir")
	if err := os.WriteFile(blockingFile, []byte("x"), 0644); err != nil {
		t.Fatalf("WriteFile blockingFile failed: %v", err)
	}

	invalidLogPath := filepath.Join(blockingFile, "app.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   invalidLogPath,
		BufferSize: 8,
		MaxSizeMB:  1,
		MaxBackups: 1,
	})
	if err == nil {
		if aw != nil {
			_ = aw.Close()
		}
		t.Fatalf("expected error when parent path is a file, got nil")
	}
}

func TestNewAsyncWriterPathIsDirectory(t *testing.T) {
	dirPath := t.TempDir()
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   dirPath,
		BufferSize: 8,
		MaxSizeMB:  1,
		MaxBackups: 1,
	})
	if err == nil {
		if aw != nil {
			_ = aw.Close()
		}
		t.Fatalf("expected error when log path is a directory, got nil")
	}
}

func TestAsyncWriterConcurrentWriteAndSync(t *testing.T) {
	logPath := filepath.Join(t.TempDir(), "concurrent.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   logPath,
		BufferSize: 64,
		MaxSizeMB:  10,
		MaxBackups: 3,
	})
	if err != nil {
		t.Fatalf("NewAsyncWriter failed: %v", err)
	}

	const goroutines = 16
	const perGoroutine = 100
	msgTemplate := "g-%02d-m-%03d\n"

	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := 0; g < goroutines; g++ {
		go func(id int) {
			defer wg.Done()
			for i := range perGoroutine {
				line := fmt.Appendf(nil, msgTemplate, id, i)
				if n, err := aw.Write(line); err != nil || n != len(line) {
					t.Errorf("goroutine %d iter %d Write got (%d, %v), want (%d, nil)", id, i, n, err, len(line))
					return
				}
				if i%20 == 0 {
					if err := aw.Sync(); err != nil {
						t.Errorf("goroutine %d iter %d Sync failed: %v", id, i, err)
						return
					}
				}
			}
		}(g)
	}

	wg.Wait()

	if err := aw.Close(); err != nil {
		t.Fatalf("Close failed: %v", err)
	}

	raw, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile failed: %v", err)
	}

	lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
	wantLines := goroutines * perGoroutine
	if len(lines) != wantLines {
		t.Fatalf("log line count got %d, want %d", len(lines), wantLines)
	}
}

func TestAsyncWriterFailedRotationWhenTargetIsDirectory(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   logPath,
		BufferSize: 16,
		MaxSizeMB:  10,
		MaxBackups: 3,
	})
	if err != nil {
		t.Fatalf("NewAsyncWriter failed: %v", err)
	}

	if _, err := aw.Write([]byte("before failed rotation\n")); err != nil {
		t.Fatalf("Write initial data failed: %v", err)
	}
	if err := aw.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	oldDate := time.Now().AddDate(0, 0, -1).Format(time.DateOnly)
	blockingBackupDir := logPath + "." + oldDate
	if err := os.MkdirAll(blockingBackupDir, 0755); err != nil {
		t.Fatalf("MkdirAll blockingBackupDir failed: %v", err)
	}
	if err := os.WriteFile(filepath.Join(blockingBackupDir, "keep.txt"), []byte("keep"), 0644); err != nil {
		t.Fatalf("WriteFile inside blockingBackupDir failed: %v", err)
	}

	aw.setCurrentDate(oldDate)

	if _, err := aw.Write([]byte("after failed rotation\n")); err != nil {
		t.Fatalf("Write after rotation trigger failed: %v", err)
	}
	if err := aw.Sync(); err != nil {
		t.Fatalf("Sync after rotation trigger failed: %v", err)
	}

	if aw.Err() == nil {
		t.Fatalf("expected non-nil recorded error after failed rotation")
	}

	if closeErr := aw.Close(); closeErr == nil {
		t.Fatalf("expected Close to return recorded rotation error, got nil")
	}

	content, err := os.ReadFile(logPath)
	if err != nil {
		t.Fatalf("ReadFile logPath failed: %v", err)
	}
	want := "before failed rotation\nafter failed rotation\n"
	if string(content) != want {
		t.Fatalf("log content got %q, want %q", string(content), want)
	}
}

func TestAsyncWriterWriteAllWhenFileNilAndPathBlocked(t *testing.T) {
	dir := t.TempDir()
	logPath := filepath.Join(dir, "app.log")
	aw, err := NewAsyncWriter(conf.GLog{
		FilePath:   logPath,
		BufferSize: 8,
		MaxSizeMB:  1,
		MaxBackups: 1,
	})
	if err != nil {
		t.Fatalf("NewAsyncWriter failed: %v", err)
	}

	if err := aw.Sync(); err != nil {
		t.Fatalf("Sync failed: %v", err)
	}

	if err := aw.file.Close(); err != nil {
		t.Fatalf("close underlying file failed: %v", err)
	}
	aw.file = nil
	if err := os.Remove(logPath); err != nil {
		t.Fatalf("Remove logPath failed: %v", err)
	}
	if err := os.Mkdir(logPath, 0755); err != nil {
		t.Fatalf("Mkdir at logPath failed: %v", err)
	}

	err = aw.writeAll([]byte("should fail\n"))
	if !errors.Is(err, ErrNoFile) {
		t.Fatalf("writeAll got %v, want error wrapping ErrNoFile", err)
	}

	_ = os.RemoveAll(logPath)
	_ = aw.openFile()
	_ = aw.Close()
}
