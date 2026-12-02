package glog

import (
	"bcdlps/ykw/internal/conf"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

var (
	ErrClosed = errors.New("async writer is closed")
	ErrNoFile = errors.New("no available log file")
)

const (
	timestampLayout   = "20060102-150405.000000000"
	defaultBufferSize = 1024
)

type writeRequest struct {
	data []byte
	fn   func()
	sync chan error
}

type AsyncWriter struct {
	mu    sync.Mutex
	errMu sync.Mutex

	filePath string
	file     *os.File

	ch   chan writeRequest
	done chan struct{}

	closed      bool
	maxSize     int64
	curSize     int64
	maxBackups  int
	currentDate string
	lastErr     error
}

func NewAsyncWriter(cfg conf.GLog) (*AsyncWriter, error) {
	absPath, err := filepath.Abs(cfg.FilePath)
	if err != nil {
		return nil, fmt.Errorf("resolve log path: %w", err)
	}

	if err := os.MkdirAll(filepath.Dir(absPath), 0755); err != nil {
		return nil, fmt.Errorf("create log dir: %w", err)
	}

	bufSize := cfg.BufferSize
	if bufSize <= 0 {
		bufSize = defaultBufferSize
	}

	aw := &AsyncWriter{
		filePath:   absPath,
		ch:         make(chan writeRequest, bufSize),
		done:       make(chan struct{}),
		maxSize:    int64(cfg.MaxSizeMB) * 1024 * 1024,
		maxBackups: cfg.MaxBackups,
	}

	if err := aw.openFile(); err != nil {
		close(aw.done)
		return nil, fmt.Errorf("open log file: %w", err)
	}

	go aw.worker()

	return aw, nil
}

func (aw *AsyncWriter) openFile() error {
	file, err := os.OpenFile(
		aw.filePath,
		os.O_CREATE|os.O_WRONLY|os.O_APPEND,
		0644,
	)
	if err != nil {
		return fmt.Errorf("open file %s: %w", aw.filePath, err)
	}

	info, err := file.Stat()
	if err != nil {
		_ = file.Close()
		return fmt.Errorf("stat file %s: %w", aw.filePath, err)
	}

	aw.file = file
	aw.curSize = info.Size()
	aw.currentDate = time.Now().Format(time.DateOnly)
	if info.Size() > 0 {
		aw.currentDate = info.ModTime().Format(time.DateOnly)
	}

	return nil
}

func (aw *AsyncWriter) setCurrentDate(date string) {
	aw.mu.Lock()
	aw.currentDate = date
	aw.mu.Unlock()
}

func (aw *AsyncWriter) getCurrentDate() string {
	aw.mu.Lock()
	defer aw.mu.Unlock()
	return aw.currentDate
}

func (aw *AsyncWriter) Write(p []byte) (int, error) {
	if len(p) == 0 {
		aw.mu.Lock()
		defer aw.mu.Unlock()
		if aw.closed {
			return 0, ErrClosed
		}
		return 0, nil
	}

	buf := make([]byte, len(p))
	copy(buf, p)

	aw.mu.Lock()
	if aw.closed {
		aw.mu.Unlock()
		return 0, ErrClosed
	}
	ch := aw.ch
	aw.mu.Unlock()

	ch <- writeRequest{data: buf}
	return len(p), nil
}

func (aw *AsyncWriter) Sync() error {
	result := make(chan error, 1)

	aw.mu.Lock()
	if aw.closed {
		aw.mu.Unlock()
		return ErrClosed
	}
	ch := aw.ch
	aw.mu.Unlock()

	ch <- writeRequest{sync: result}
	return <-result
}

func (aw *AsyncWriter) setError(err error) {
	if err == nil {
		return
	}

	aw.errMu.Lock()
	defer aw.errMu.Unlock()
	if aw.lastErr == nil {
		aw.lastErr = err
	}
}

func (aw *AsyncWriter) Err() error {
	aw.errMu.Lock()
	defer aw.errMu.Unlock()
	return aw.lastErr
}

func (aw *AsyncWriter) writeAll(data []byte) error {
	if aw.file == nil {
		if err := aw.openFile(); err != nil {
			return fmt.Errorf("%w: %w", ErrNoFile, err)
		}
	}

	for len(data) > 0 {
		n, err := aw.file.Write(data)
		if n > 0 {
			aw.curSize += int64(n)
			data = data[n:]
		}

		if err != nil {
			return fmt.Errorf("write file: %w", err)
		}

		if n == 0 {
			return io.ErrShortWrite
		}
	}

	return nil
}

func (aw *AsyncWriter) worker() {
	defer close(aw.done)

	for req := range aw.ch {
		if req.fn != nil {
			req.fn()
		}

		if req.sync != nil {
			var err error
			if aw.file == nil {
				err = ErrNoFile
			} else if syncErr := aw.file.Sync(); syncErr != nil {
				err = fmt.Errorf("sync file: %w", syncErr)
			}

			if err != nil {
				aw.setError(err)
			}

			req.sync <- err
			continue
		}

		if req.data != nil {
			if err := aw.writeData(req.data); err != nil {
				aw.setError(fmt.Errorf("write log: %w", err))
			}
		}
	}

	if aw.file != nil {
		if err := aw.file.Close(); err != nil {
			aw.setError(fmt.Errorf("close log file: %w", err))
		}
		aw.file = nil
	}
}

func (aw *AsyncWriter) writeData(data []byte) error {
	nowDate := time.Now().Format(time.DateOnly)
	curDate := aw.getCurrentDate()
	dateChanged := nowDate != curDate

	if dateChanged && aw.curSize == 0 {
		aw.setCurrentDate(nowDate)
		dateChanged = false
	}

	sizeExceeded := false
	if aw.maxSize > 0 && aw.curSize > 0 {
		if aw.curSize >= aw.maxSize || int64(len(data)) > aw.maxSize-aw.curSize {
			sizeExceeded = true
		}
	}

	var rotateErr error
	if dateChanged || sizeExceeded {
		if err := aw.rotate(nowDate, dateChanged); err != nil {
			rotateErr = fmt.Errorf("rotate log: %w", err)
		}
	}

	if aw.file != nil {
		if writeErr := aw.writeAll(data); writeErr != nil {
			if rotateErr != nil {
				return errors.Join(rotateErr, writeErr)
			}
			return writeErr
		}
	}

	return rotateErr
}

func (aw *AsyncWriter) rotate(nowDate string, dateChanged bool) error {
	oldDate := aw.getCurrentDate()

	if aw.file != nil {
		err := aw.file.Close()
		aw.file = nil
		if err != nil {
			closeErr := fmt.Errorf("close current log file: %w", err)
			if reopenErr := aw.openFile(); reopenErr != nil {
				return errors.Join(closeErr, fmt.Errorf("reopen log file: %w", reopenErr))
			}
			return closeErr
		}
	}

	backupName, err := aw.backupName(oldDate, dateChanged)
	if err != nil {
		nameErr := fmt.Errorf("build backup name: %w", err)
		if reopenErr := aw.openFile(); reopenErr != nil {
			return errors.Join(nameErr, fmt.Errorf("reopen log file: %w", reopenErr))
		}
		return nameErr
	}

	if err := os.Rename(aw.filePath, backupName); err != nil {
		renameErr := fmt.Errorf("rename log file to %s: %w", backupName, err)
		if reopenErr := aw.openFile(); reopenErr != nil {
			return errors.Join(renameErr, fmt.Errorf("reopen log file: %w", reopenErr))
		}
		return renameErr
	}

	if err := aw.openFile(); err != nil {
		return fmt.Errorf("open new log file: %w", err)
	}

	aw.setCurrentDate(nowDate)

	if err := aw.cleanBackups(); err != nil {
		aw.setError(fmt.Errorf("clean backups: %w", err))
	}

	return nil
}

func (aw *AsyncWriter) backupName(oldDate string, dateChanged bool) (string, error) {
	var suffix string
	if dateChanged {
		suffix = oldDate
	} else {
		suffix = time.Now().Format(timestampLayout)
	}

	baseName := aw.filePath + "." + suffix
	for i := 0; ; i++ {
		candidate := baseName
		if i > 0 {
			candidate = fmt.Sprintf("%s.%d", baseName, i)
		}

		info, err := os.Lstat(candidate)
		if errors.Is(err, os.ErrNotExist) {
			return candidate, nil
		}
		if err != nil {
			return "", fmt.Errorf("check backup path %s: %w", candidate, err)
		}
		if i == 0 && info.IsDir() {
			return "", fmt.Errorf("backup path %s is a directory", candidate)
		}
	}
}

func (aw *AsyncWriter) cleanBackups() error {
	if aw.maxBackups <= 0 {
		return nil
	}

	dir := filepath.Dir(aw.filePath)
	base := filepath.Base(aw.filePath)
	prefix := base + "."

	entries, err := os.ReadDir(dir)
	if err != nil {
		return fmt.Errorf("read log dir %s: %w", dir, err)
	}

	type backup struct {
		path    string
		modTime time.Time
	}

	var backups []backup
	var errs []error

	for _, entry := range entries {
		name := entry.Name()
		if !strings.HasPrefix(name, prefix) || !entry.Type().IsRegular() {
			continue
		}

		suffix := strings.TrimPrefix(name, prefix)
		if !isBackupName(suffix) {
			continue
		}

		info, err := entry.Info()
		if err != nil {
			errs = append(errs, fmt.Errorf("stat backup %s: %w", name, err))
			continue
		}

		backups = append(backups, backup{
			path:    filepath.Join(dir, name),
			modTime: info.ModTime(),
		})
	}

	if len(backups) <= aw.maxBackups {
		return errors.Join(errs...)
	}

	sort.Slice(backups, func(i, j int) bool {
		if backups[i].modTime.Equal(backups[j].modTime) {
			return backups[i].path > backups[j].path
		}
		return backups[i].modTime.After(backups[j].modTime)
	})

	for _, item := range backups[aw.maxBackups:] {
		if err := os.Remove(item.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			errs = append(errs, fmt.Errorf("remove backup %s: %w", item.path, err))
		}
	}

	return errors.Join(errs...)
}

func isBackupName(name string) bool {
	if matchesLayoutOrSeq(name, time.DateOnly) {
		return true
	}
	return matchesLayoutOrSeq(name, timestampLayout)
}

func matchesLayoutOrSeq(name, layout string) bool {
	if _, err := time.Parse(layout, name); err == nil {
		return true
	}

	last := strings.LastIndex(name, ".")
	if last <= 0 {
		return false
	}

	prefix := name[:last]
	if _, err := time.Parse(layout, prefix); err != nil {
		return false
	}

	return isPositiveNumber(name[last+1:])
}

func isPositiveNumber(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

func (aw *AsyncWriter) Close() error {
	aw.mu.Lock()
	if !aw.closed {
		aw.closed = true
		close(aw.ch)
	}
	aw.mu.Unlock()

	<-aw.done
	return aw.Err()
}

func SetupLogger(cfg conf.GLog) (*slog.Logger, *AsyncWriter, error) {
	if conf.Debug {
		handler := slog.NewTextHandler(os.Stdout, &slog.HandlerOptions{
			Level: slog.LevelDebug,
		})
		return slog.New(handler), nil, nil
	}

	asyncWriter, err := NewAsyncWriter(cfg)
	if err != nil {
		return nil, nil, fmt.Errorf("setup async logger: %w", err)
	}

	handler := slog.NewJSONHandler(asyncWriter, &slog.HandlerOptions{
		Level: cfg.Level,
	})

	return slog.New(handler), asyncWriter, nil
}
