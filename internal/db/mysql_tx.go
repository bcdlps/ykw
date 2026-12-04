package db

import (
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"context"
	"database/sql"
	"errors"
	"fmt"
)

type txContextKey struct{}

func WithTx(ctx context.Context, tx *sql.Tx) context.Context {
	if ctx == nil || tx == nil {
		return ctx
	}
	return context.WithValue(ctx, txContextKey{}, tx)
}

func TxFromContext(ctx context.Context) (*sql.Tx, bool) {
	if ctx == nil {
		return nil, false
	}
	tx, ok := ctx.Value(txContextKey{}).(*sql.Tx)
	return tx, ok && tx != nil
}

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

func (m *TxManager) Queries() *sqlc.Queries {
	if m == nil {
		return nil
	}
	return m.queries
}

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

	if existingTx, ok := TxFromContext(ctx); ok {
		return fn(ctx, m.queries.WithTx(existingTx))
	}

	tx, err := m.database.BeginTx(ctx, opts)
	if err != nil {
		return fmt.Errorf("transaction: begin: %w", err)
	}

	defer func() {
		_ = tx.Rollback()
	}()

	txCtx := WithTx(ctx, tx)
	qtx := m.queries.WithTx(tx)

	if err := fn(txCtx, qtx); err != nil {
		return err
	}

	if err := tx.Commit(); err != nil {
		return fmt.Errorf("transaction: commit: %w", err)
	}

	return nil
}
