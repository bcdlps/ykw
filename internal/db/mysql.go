package db

import (
	"bcdlps/ykw/internal/conf"
	"context"
	"database/sql"
	"fmt"
)

func NewMySQL(ctx context.Context, cfg conf.Database) (*sql.DB, error) {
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
