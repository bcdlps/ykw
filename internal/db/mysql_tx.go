package db

import (
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type TxFunc func(ctx context.Context, q *sqlc.Queries) error

type TxManager struct {
	database *sql.DB
	queries  *sqlc.Queries
}

func NewTxManager(database *sql.DB) (*TxManager, error) {
	if database == nil {
		return nil, errors.New("transaction: database is nil")
	}

	return &TxManager{
		database: database,
		queries:  sqlc.New(database),
	}, nil
}

// WithinTransaction executes fn inside a MySQL transaction.
//
// The transaction rolls back when fn returns an error or panics,
// and commits only when fn succeeds.
func (m *TxManager) WithinTransaction(
	ctx context.Context,
	opts *sql.TxOptions,
	fn TxFunc,
) error {
	if m == nil || m.database == nil || m.queries == nil {
		return errors.New("transaction: manager is not initialized")
	}

	if fn == nil {
		return errors.New("transaction: callback is nil")
	}

	if err := ctx.Err(); err != nil {
		return fmt.Errorf("transaction: context: %w", err)
	}

	tx, err := m.database.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("transaction: begin: %w", err)
	}

	// Safety rollback for callback errors, panics, or commit failures.
	// Rollback after a committed transaction returns sql.ErrTxDone.
	defer func() {
		_ = tx.Rollback()
	}()

	qtx := m.queries.WithTx(tx)

	if err := fn(ctx, qtx); err != nil {
		return fmt.Errorf("transaction: execute: %w", err)
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("transaction: commit: %w", err)
	}

	return nil
}
