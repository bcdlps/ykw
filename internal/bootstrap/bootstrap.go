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
	"fmt"
	"log"
	"log/slog"
	"os"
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
		fatalSetup("init cookie util failed", err)
	}

	initCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	conn, err := db.InitDB(initCtx, cfg.Database)
	if err != nil {
		fatalSetup("init mysql failed", err)
	}
	dbConn = conn

	if err := redis.Init(cfg.Redis); err != nil {
		fatalSetup("init redis failed", err)
	}

	if err := db.RunMigrationsFS(initCtx, cfg.Database, sqlassets.MySQLMigrationsFS, "migrations/mysql"); err != nil {
		fatalSetup("run mysql migrations failed", err)
	}

	tm, err := db.NewTxManager(dbConn)
	if err != nil {
		fatalSetup("init tx manager failed", err)
	}
	txManager = tm

	srv, err := http.New(dbConn, txManager)
	if err != nil {
		fatalSetup("init http server failed", err)
	}
	httpServer = srv

	go func() {
		if err := httpServer.Start(); err != nil {
			fatalSetup("http server stopped with error", err)
		}
	}()
}

func fatalSetup(msg string, err error) {
	slog.Error(msg, "err", err)
	failSetup()
	if !conf.Debug {
		fmt.Fprintf(os.Stderr, "%s: %v\n", msg, err)
	}
	log.Fatalf("%s: %v", msg, err)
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
