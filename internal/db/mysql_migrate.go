package db

import (
	"bcdlps/ykw/internal/conf"
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"

	migrate "github.com/golang-migrate/migrate/v4"
	"github.com/golang-migrate/migrate/v4/database"
	migrateMySQL "github.com/golang-migrate/migrate/v4/database/mysql"
	_ "github.com/golang-migrate/migrate/v4/source/file"
	"github.com/golang-migrate/migrate/v4/source/iofs"
)

func openMigrationDriver(
	ctx context.Context,
	cfg conf.Database,
	maxConns int,
) (*sql.DB, database.Driver, error) {
	if cfg.DriverType() != conf.DBDriverMySQL {
		return nil, nil, fmt.Errorf("migration: unsupported database type %q", cfg.Type)
	}

	if err := ctx.Err(); err != nil {
		return nil, nil, fmt.Errorf("migration: context: %w", err)
	}

	dsn, err := cfg.DSN(true)
	if err != nil {
		return nil, nil, fmt.Errorf("migration: build dsn: %w", err)
	}

	databaseConn, err := sql.Open(conf.DBDriverMySQL, dsn)
	if err != nil {
		return nil, nil, fmt.Errorf("migration: open database: %w", err)
	}

	databaseConn.SetMaxOpenConns(maxConns)
	databaseConn.SetMaxIdleConns(maxConns)
	databaseConn.SetConnMaxLifetime(cfg.ConnMaxLifetime)
	databaseConn.SetConnMaxIdleTime(cfg.ConnMaxIdleTime)

	pingCtx, cancel := context.WithTimeout(ctx, cfg.ConnectTimeout)
	defer cancel()

	if err := databaseConn.PingContext(pingCtx); err != nil {
		_ = databaseConn.Close()
		return nil, nil, fmt.Errorf("migration: ping database: %w", err)
	}

	driver, err := migrateMySQL.WithInstance(
		databaseConn,
		&migrateMySQL.Config{
			DatabaseName: cfg.Database,
		},
	)
	if err != nil {
		_ = databaseConn.Close()
		return nil, nil, fmt.Errorf("migration: create database driver: %w", err)
	}

	return databaseConn, driver, nil
}

func applyMigrations(m *migrate.Migrate) error {
	if err := m.Up(); err != nil {
		if errors.Is(err, migrate.ErrNoChange) {
			return nil
		}

		version, dirty, versionErr := m.Version()
		if versionErr != nil {
			return fmt.Errorf("migration: apply: %w", err)
		}

		return fmt.Errorf(
			"migration: apply failed (version=%d, dirty=%t): %w",
			version,
			dirty,
			err,
		)
	}

	return nil
}

func RunMigrations(
	ctx context.Context,
	cfg conf.Database,
	migrationsDir string,
) error {
	if migrationsDir == "" {
		return errors.New("migration: directory is required")
	}

	absDir, err := filepath.Abs(migrationsDir)
	if err != nil {
		return fmt.Errorf("migration: resolve directory: %w", err)
	}

	info, err := os.Stat(absDir)
	if err != nil {
		return fmt.Errorf("migration: stat directory: %w", err)
	}

	if !info.IsDir() {
		return errors.New("migration: path is not a directory")
	}

	databaseConn, databaseDriver, err := openMigrationDriver(ctx, cfg, 1)
	if err != nil {
		return err
	}
	defer databaseConn.Close()

	sourceURL := (&url.URL{
		Scheme: "file",
		Path:   filepath.ToSlash(absDir),
	}).String()

	m, err := migrate.NewWithDatabaseInstance(
		sourceURL,
		conf.DBDriverMySQL,
		databaseDriver,
	)
	if err != nil {
		_ = databaseDriver.Close()
		return fmt.Errorf("migration: initialize: %w", err)
	}
	defer func() {
		_, _ = m.Close()
	}()

	return applyMigrations(m)
}

func RunMigrationsFS(
	ctx context.Context,
	cfg conf.Database,
	migrationsFS embed.FS,
	subDir string,
) error {
	if subDir == "" {
		return errors.New("migration: subdir is required")
	}

	subFS, err := fs.Sub(migrationsFS, subDir)
	if err != nil {
		return fmt.Errorf("migration: sub fs %q: %w", subDir, err)
	}

	databaseConn, databaseDriver, err := openMigrationDriver(ctx, cfg, 1)
	if err != nil {
		return err
	}
	defer databaseConn.Close()

	sourceDriver, err := iofs.New(subFS, ".")
	if err != nil {
		_ = databaseDriver.Close()
		return fmt.Errorf("migration: create iofs source: %w", err)
	}

	m, err := migrate.NewWithInstance(
		"iofs",
		sourceDriver,
		conf.DBDriverMySQL,
		databaseDriver,
	)
	if err != nil {
		_ = sourceDriver.Close()
		_ = databaseDriver.Close()
		return fmt.Errorf("migration: initialize: %w", err)
	}
	defer func() {
		_, _ = m.Close()
	}()

	return applyMigrations(m)
}

func MigrationVersion(
	ctx context.Context,
	cfg conf.Database,
) (int, bool, error) {
	databaseConn, driver, err := openMigrationDriver(ctx, cfg, 1)
	if err != nil {
		return 0, false, err
	}
	defer databaseConn.Close()
	defer driver.Close()

	version, dirty, err := driver.Version()
	if err != nil {
		return 0, false, fmt.Errorf("migration: get version: %w", err)
	}

	return version, dirty, nil
}
