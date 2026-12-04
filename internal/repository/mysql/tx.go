package mysql

import (
	"bcdlps/ykw/internal/db"
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/service"
	"context"
	"database/sql"
)

func toSQLTxOptions(opts *service.TxOptions) *sql.TxOptions {
	if opts == nil {
		return nil
	}
	return &sql.TxOptions{
		ReadOnly: opts.ReadOnly,
	}
}

func queriesWithContext(ctx context.Context, base *sqlc.Queries) *sqlc.Queries {
	if base == nil {
		return nil
	}
	if tx, ok := db.TxFromContext(ctx); ok {
		return base.WithTx(tx)
	}
	return base
}
