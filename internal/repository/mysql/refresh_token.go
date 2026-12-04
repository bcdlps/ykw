package mysql

import (
	"bcdlps/ykw/internal/db"
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/internal/service"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type RefreshTokenRepository struct {
	queries   *sqlc.Queries
	txManager *db.TxManager
}

func NewRefreshTokenRepository(txManager *db.TxManager) (*RefreshTokenRepository, error) {
	if txManager == nil || txManager.Queries() == nil {
		return nil, errors.New("repository: txManager is nil")
	}
	return &RefreshTokenRepository{
		queries:   txManager.Queries(),
		txManager: txManager,
	}, nil
}

func newRefreshTokenRepositoryWithQueries(q *sqlc.Queries, txManager *db.TxManager) *RefreshTokenRepository {
	return &RefreshTokenRepository{
		queries:   q,
		txManager: txManager,
	}
}

var _ service.RefreshTokenRepository = (*RefreshTokenRepository)(nil)

func (r *RefreshTokenRepository) WithinTx(
	ctx context.Context,
	opts *service.TxOptions,
	fn func(ctx context.Context, txRepo service.RefreshTokenRepository) error,
) error {
	return r.txManager.WithinTransaction(ctx, toSQLTxOptions(opts), func(txCtx context.Context, q *sqlc.Queries) error {
		return fn(txCtx, newRefreshTokenRepositoryWithQueries(q, r.txManager))
	})
}

func (r *RefreshTokenRepository) Create(ctx context.Context, params service.CreateRefreshTokenParams) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenCreate(ctx, sqlc.RefreshTokenCreateParams{
		Realm:     params.Realm,
		AppID:     params.AppID,
		UserID:    params.UserID,
		SessionID: params.SessionID,
		Jti:       params.JTI,
		Identity:  params.Identity,
		ExpiresAt: params.ExpiresAt,
		CreatedAt: params.Now,
	})
	if err != nil {
		return fmt.Errorf("refresh token create: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) Get(ctx context.Context, id int64) (service.RefreshToken, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.RefreshTokenGetByID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.RefreshToken{}, service.ErrRefreshTokenNotFound
		}
		return service.RefreshToken{}, fmt.Errorf("refresh token get by id: %w", err)
	}
	return mapRefreshTokenRow(row)
}

func (r *RefreshTokenRepository) GetByIdentity(ctx context.Context, identity []byte) (service.RefreshToken, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.RefreshTokenGetByIdentity(ctx, identity[:])
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.RefreshToken{}, service.ErrRefreshTokenNotFound
		}
		return service.RefreshToken{}, fmt.Errorf("refresh token get by identity: %w", err)
	}
	return mapRefreshTokenRow(row)
}

func (r *RefreshTokenRepository) GetByJTI(ctx context.Context, jti []byte) (service.RefreshToken, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.RefreshTokenGetByJTI(ctx, jti)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.RefreshToken{}, service.ErrRefreshTokenNotFound
		}
		return service.RefreshToken{}, fmt.Errorf("refresh token get by jti: %w", err)
	}
	return mapRefreshTokenRow(row)
}

func (r *RefreshTokenRepository) MarkUsed(ctx context.Context, id int64, usedAt, now time.Time) (int64, error) {
	q := queriesWithContext(ctx, r.queries)
	rowsAffected, err := q.RefreshTokenMarkUsed(ctx, sqlc.RefreshTokenMarkUsedParams{
		UsedAt: &usedAt,
		ID:     id,
		Now:    now,
	})
	if err != nil {
		return 0, fmt.Errorf("refresh token mark used: %w", err)
	}
	return rowsAffected, nil
}

func (r *RefreshTokenRepository) RevokeByID(ctx context.Context, id int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenRevokeByID(ctx, sqlc.RefreshTokenRevokeByIDParams{
		RevokedAt: &now,
		ID:        id,
	})
	if err != nil {
		return fmt.Errorf("refresh token revoke by id: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) RevokeBySession(ctx context.Context, sessionID int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenRevokeBySession(ctx, sqlc.RefreshTokenRevokeBySessionParams{
		RevokedAt: &now,
		SessionID: sessionID,
	})
	if err != nil {
		return fmt.Errorf("refresh token revoke by session: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) RevokeByUserRealmApp(
	ctx context.Context,
	userID int64,
	realm enum.Realm,
	appID int64,
	now time.Time,
) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenRevokeByUserRealmApp(ctx, sqlc.RefreshTokenRevokeByUserRealmAppParams{
		RevokedAt: &now,
		UserID:    userID,
		Realm:     realm,
		AppID:     appID,
	})
	if err != nil {
		return fmt.Errorf("refresh token revoke by user realm app: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) RevokeByApp(ctx context.Context, appID int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenRevokeByApp(ctx, sqlc.RefreshTokenRevokeByAppParams{
		RevokedAt: &now,
		AppID:     appID,
	})
	if err != nil {
		return fmt.Errorf("refresh token revoke by app: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) RevokeAllByUser(ctx context.Context, userID int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenRevokeAllByUser(ctx, sqlc.RefreshTokenRevokeAllByUserParams{
		RevokedAt: &now,
		UserID:    userID,
	})
	if err != nil {
		return fmt.Errorf("refresh token revoke all by user: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) DeleteExpiredOrRevoked(ctx context.Context, expiredBefore time.Time, revokedBefore *time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.RefreshTokenDeleteExpiredOrRevoked(ctx, sqlc.RefreshTokenDeleteExpiredOrRevokedParams{
		ExpiredBefore: expiredBefore,
		RevokedBefore: revokedBefore,
	})
	if err != nil {
		return fmt.Errorf("refresh token delete expired or revoked: %w", err)
	}
	return nil
}

func (r *RefreshTokenRepository) Rotate(
	ctx context.Context,
	tokenID int64,
	next service.CreateRefreshTokenParams,
	now time.Time,
) (service.RefreshToken, error) {
	var created service.RefreshToken
	err := r.txManager.WithinTransaction(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		affected, err := q.RefreshTokenMarkUsed(txCtx, sqlc.RefreshTokenMarkUsedParams{
			UsedAt: &now,
			ID:     tokenID,
			Now:    now,
		})
		if err != nil {
			return fmt.Errorf("mark refresh token used: %w", err)
		}

		if affected == 0 {
			existing, err := q.RefreshTokenGetByID(txCtx, tokenID)
			if err != nil {
				if errors.Is(err, sql.ErrNoRows) {
					return service.ErrRefreshTokenNotFound
				}
				return fmt.Errorf("get refresh token after failed mark: %w", err)
			}
			if existing.UsedAt != nil && existing.RevokedAt == nil {
				_ = q.RefreshTokenRevokeBySession(txCtx, sqlc.RefreshTokenRevokeBySessionParams{
					RevokedAt: &now,
					SessionID: existing.SessionID,
				})
				_ = q.SessionRevokeByID(txCtx, sqlc.SessionRevokeByIDParams{
					ID:        existing.SessionID,
					RevokedAt: &now,
					UpdatedAt: now,
				})
				return service.ErrRefreshTokenReused
			}
			return service.ErrRefreshTokenInvalid
		}

		if err := q.RefreshTokenCreate(txCtx, sqlc.RefreshTokenCreateParams{
			Realm:     next.Realm,
			AppID:     next.AppID,
			UserID:    next.UserID,
			SessionID: next.SessionID,
			Jti:       next.JTI,
			Identity:  next.Identity[:],
			ExpiresAt: next.ExpiresAt,
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("create rotated refresh token: %w", err)
		}

		created = service.RefreshToken{
			Realm:     next.Realm,
			AppID:     next.AppID,
			UserID:    next.UserID,
			SessionID: next.SessionID,
			JTI:       next.JTI,
			Identity:  next.Identity,
			ExpiresAt: next.ExpiresAt,
			CreatedAt: now,
		}
		return nil
	})
	if err != nil {
		return service.RefreshToken{}, err
	}
	return created, nil
}

func mapRefreshTokenRow(row sqlc.RefreshToken) (service.RefreshToken, error) {
	if len(row.Identity) != 32 {
		return service.RefreshToken{}, fmt.Errorf("invalid refresh token identity length: %d", len(row.Identity))
	}
	idBytes := make([]byte, len(row.Identity))
	copy(idBytes, row.Identity)
	return service.RefreshToken{
		ID:        row.ID,
		Realm:     row.Realm,
		AppID:     row.AppID,
		UserID:    row.UserID,
		SessionID: row.SessionID,
		JTI:       row.Jti,
		Identity:  idBytes,
		ExpiresAt: row.ExpiresAt,
		UsedAt:    row.UsedAt,
		RevokedAt: row.RevokedAt,
		CreatedAt: row.CreatedAt,
	}, nil
}
