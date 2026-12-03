package bootstrap

import (
	"bcdlps/ykw/internal/cache/redis"
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/db"
	"bcdlps/ykw/internal/glog"
	"bcdlps/ykw/internal/password"
	"bcdlps/ykw/internal/transport/http"
	"bcdlps/ykw/internal/transport/http/cookieutil"
	sqlassets "bcdlps/ykw/sql"
	"context"
	"database/sql"
	"log"
	"log/slog"
	"sync"
	"time"
)

var (
	httpServer  *http.Server
	logWriter   *glog.AsyncWriter
	dbConn      *sql.DB
	txManager   *db.TxManager
	releaseOnce sync.Once
)

func DB() *sql.DB {
	return dbConn
}

func TxManager() *db.TxManager {
	return txManager
}

func Setup() {
	if err := conf.Load(); err != nil {
		log.Fatalf("load config failed: %v", err)
	}

	cfg := conf.Get()
	logger, aw, err := glog.SetupLogger(cfg.GLog)
	if err != nil {
		log.Fatalf("init logger failed: %v", err)
	}
	slog.SetDefault(logger)
	logWriter = aw

	password.Init()

	if err := cookieutil.Init(cfg.Cookie); err != nil {
		slog.Error("init cookie util failed", "err", err)
		failSetup()
		log.Fatalf("init cookie util failed: %v", err)
	}

	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := db.InitDB(initCtx, cfg.Database)
	if err != nil {
		slog.Error("init mysql failed", "err", err)
		failSetup()
		log.Fatalf("init mysql failed: %v", err)
	}
	dbConn = conn

	if err := redis.Init(cfg.Redis); err != nil {
		slog.Error("init redis failed", "err", err)
		failSetup()
		log.Fatalf("init redis failed: %v", err)
	}

	if err := db.RunMigrationsFS(initCtx, cfg.Database, sqlassets.MySQLMigrationsFS, "migrations/mysql"); err != nil {
		slog.Error("run mysql migrations failed", "err", err)
		failSetup()
		log.Fatalf("run mysql migrations failed: %v", err)
	}

	tm, err := db.NewTxManager(dbConn)
	if err != nil {
		slog.Error("init tx manager failed", "err", err)
		failSetup()
		log.Fatalf("init tx manager failed: %v", err)
	}
	txManager = tm

	srv, err := http.New(dbConn, txManager)
	if err != nil {
		slog.Error("init http server failed", "err", err)
		failSetup()
		log.Fatalf("init http server failed: %v", err)
	}
	httpServer = srv

	go func() {
		if err := httpServer.Start(); err != nil {
			slog.Error("http server stopped with error", "err", err)
			failSetup()
			log.Fatalf("http server stopped with error: %v", err)
		}
	}()
}

func Release() {
	releaseOnce.Do(func() {
		if httpServer != nil {
			shutdownTimeout := conf.Get().HTTP.ShutdownTimeout
			if shutdownTimeout <= 0 {
				shutdownTimeout = 10 * time.Second
			}

			ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
			defer cancel()

			if err := httpServer.Shutdown(ctx); err != nil {
				slog.Error("http server shutdown error", "err", err)
			} else {
				slog.Info("bye, ykw")
			}
		}

		cleanupSetup()
	})
}

func failSetup() {
	cleanupSetup()
}

func cleanupSetup() {
	closeRedis()
	closeDB()
	syncLogWriter()
	closeLogWriter()
}

func closeRedis() {
	if err := redis.Close(); err != nil {
		slog.Error("close redis connection failed", "err", err)
	}
}

func closeDB() {
	if dbConn == nil {
		return
	}

	if err := dbConn.Close(); err != nil {
		slog.Error("close mysql connection failed", "err", err)
	}
	dbConn = nil
}

func syncLogWriter() {
	if logWriter == nil {
		return
	}

	if err := logWriter.Sync(); err != nil {
		slog.Error("sync log writer failed", "err", err)
	}
}

func closeLogWriter() {
	if logWriter == nil {
		return
	}

	if err := logWriter.Close(); err != nil {
		slog.Error("close log writer failed", "err", err)
	}
	logWriter = nil
}
