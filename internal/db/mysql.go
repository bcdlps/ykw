package db

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"sync"
	"time"

	"bcdlps/ykw/internal/conf"
)

const defaultPingTimeout = 5 * time.Second

var (
	once     sync.Once
	instance *sql.DB
	initErr  error

	ErrDBNotInitialized = errors.New("db: database is not initialized")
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

func Ping(ctx context.Context) error {
	if instance == nil {
		return ErrDBNotInitialized
	}

	if ctx == nil {
		ctx = context.Background()
	}

	pingCtx := ctx
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		pingCtx, cancel = context.WithTimeout(ctx, defaultPingTimeout)
		defer cancel()
	}

	if err := instance.PingContext(pingCtx); err != nil {
		return fmt.Errorf("mysql: ping database: %w", err)
	}
	return nil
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
