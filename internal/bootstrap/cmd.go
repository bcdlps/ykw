package bootstrap

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/db"
	"bcdlps/ykw/internal/glog"
	"bcdlps/ykw/internal/password"
	sqlassets "bcdlps/ykw/sql"
)

var (
	cmdSetupOnce   sync.Once
	cmdReleaseOnce sync.Once
	cmdTxManager   *db.TxManager
	cmdLogWriter   *glog.AsyncWriter
)

func CmdTxManager() *db.TxManager {
	return cmdTxManager
}

func SetupCmd() error {
	var setupErr error

	cmdSetupOnce.Do(func() {
		if err := conf.Load(); err != nil {
			setupErr = fmt.Errorf("load config failed: %w", err)
			return
		}

		cfg := conf.Get()
		logger, aw, err := glog.SetupLogger(cfg.GLog)
		if err != nil {
			setupErr = fmt.Errorf("init logger failed: %w", err)
			return
		}
		conf.Debug = true
		slog.SetDefault(logger)
		cmdLogWriter = aw

		password.Init()

		initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()

		conn, err := db.InitDB(initCtx, cfg.Database)
		if err != nil {
			slog.Error("init mysql failed", "err", err)
			cleanupCmd()
			setupErr = fmt.Errorf("init mysql failed: %w", err)
			return
		}

		if err := db.RunMigrationsFS(initCtx, cfg.Database, sqlassets.MySQLMigrationsFS, "migrations/mysql"); err != nil {
			slog.Error("run mysql migrations failed", "err", err)
			_ = conn.Close()
			cleanupCmd()
			setupErr = fmt.Errorf("run mysql migrations failed: %w", err)
			return
		}

		tm, err := db.NewTxManager(conn)
		if err != nil {
			slog.Error("init tx manager failed", "err", err)
			_ = conn.Close()
			cleanupCmd()
			setupErr = fmt.Errorf("init tx manager failed: %w", err)
			return
		}
		cmdTxManager = tm
	})

	return setupErr
}

func ReleaseCmd() {
	cmdReleaseOnce.Do(func() {
		cleanupCmd()
	})
}

func cleanupCmd() {
	if cmdTxManager != nil {
		cmdTxManager = nil
	}

	if cmdLogWriter != nil {
		if err := cmdLogWriter.Sync(); err != nil {
			slog.Error("sync log writer failed", "err", err)
		}
		if err := cmdLogWriter.Close(); err != nil {
			slog.Error("close log writer failed", "err", err)
		}
		cmdLogWriter = nil
	}
}
