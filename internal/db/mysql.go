package db

import (
	"context"
	"database/sql"
	"fmt"
	"sync"

	"bcdlps/ykw/internal/conf"
)

var (
	once     sync.Once
	instance *sql.DB
	initErr  error
)

func InitDB(ctx context.Context, cfg conf.Database) (*sql.DB, error) {
	once.Do(func() {
		instance, initErr = newMySQL(ctx, cfg)
	})
	if initErr != nil {
		return nil, initErr
	}
	return instance, nil
}

func newMySQL(ctx context.Context, cfg conf.Database) (*sql.DB, error) {
	if cfg.DriverType() != conf.DBDriverMySQL {
		return nil, fmt.Errorf("mysql: unsupported database type %q", cfg.Type)
	}

	dsn, err := cfg.DSN(false)
	if err != nil {
		return nil, fmt.Errorf("mysql: build dsn: %w", err)
	}

	database, err := sql.Open(conf.DBDriverMySQL, dsn)
	if err != nil {
		return nil, fmt.Errorf("mysql: open connection: %w", err)
	}

	database.SetMaxOpenConns(cfg.MaxOpenConns)
	database.SetMaxIdleConns(cfg.MaxIdleConns)
	database.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	database.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()

	if err := database.PingContext(pingCtx); err != nil {
		_ = database.Close()
		return nil, fmt.Errorf("mysql: ping database: %w", err)
	}

	return database, nil
}
