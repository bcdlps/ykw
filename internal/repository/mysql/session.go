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

type SessionRepository struct {
	queries   *sqlc.Queries
	txManager *db.TxManager
}

func NewSessionRepository(txManager *db.TxManager) (*SessionRepository, error) {
	if txManager == nil || txManager.Queries() == nil {
		return nil, errors.New("repository: txManager is nil")
	}
	return &SessionRepository{
		queries:   txManager.Queries(),
		txManager: txManager,
	}, nil
}

func newSessionRepositoryWithQueries(q *sqlc.Queries, txManager *db.TxManager) *SessionRepository {
	return &SessionRepository{
		queries:   q,
		txManager: txManager,
	}
}

var _ service.SessionRepository = (*SessionRepository)(nil)

func (r *SessionRepository) WithinTx(
	ctx context.Context,
	opts *service.TxOptions,
	fn func(ctx context.Context, txRepo service.SessionRepository) error,
) error {
	return r.txManager.WithinTransaction(ctx, toSQLTxOptions(opts), func(txCtx context.Context, q *sqlc.Queries) error {
		return fn(txCtx, newSessionRepositoryWithQueries(q, r.txManager))
	})
}

func (r *SessionRepository) Create(ctx context.Context, params service.CreateSessionParams) (int64, error) {
	q := queriesWithContext(ctx, r.queries)
	id, err := q.SessionCreate(ctx, sqlc.SessionCreateParams{
		Realm:        params.Realm,
		AppID:        params.AppID,
		UserID:       params.UserID,
		Identity:     params.Identity,
		AuthMethod:   params.AuthMethod,
		Ip:           params.IP,
		UserAgent:    params.UserAgent,
		LastActiveAt: params.LastActiveAt,
		ExpiresAt:    params.ExpiresAt,
		CreatedAt:    params.Now,
		UpdatedAt:    params.Now,
	})
	if err != nil {
		return 0, fmt.Errorf("session create: %w", err)
	}
	return id, nil
}

func (r *SessionRepository) Get(ctx context.Context, id int64) (service.Session, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.SessionGetByID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.Session{}, service.ErrSessionNotFound
		}
		return service.Session{}, fmt.Errorf("session get by id: %w", err)
	}
	return mapSessionRow(row), nil
}

func (r *SessionRepository) GetByIdentity(ctx context.Context, identity []byte) (service.Session, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.SessionGetByIdentity(ctx, identity)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.Session{}, service.ErrSessionNotFound
		}
		return service.Session{}, fmt.Errorf("session get by identity: %w", err)
	}
	return mapSessionRow(row), nil
}

func (r *SessionRepository) GetActiveByUserRealmApp(
	ctx context.Context,
	userID int64,
	realm enum.Realm,
	appID int64,
	now time.Time,
) (service.Session, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.SessionGetActiveByUserRealmApp(ctx, sqlc.SessionGetActiveByUserRealmAppParams{
		UserID: userID,
		Realm:  realm,
		AppID:  appID,
		Now:    now,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.Session{}, service.ErrSessionNotFound
		}
		return service.Session{}, fmt.Errorf("session get active by user realm app: %w", err)
	}
	return mapSessionRow(row), nil
}

func (r *SessionRepository) ListByUserRealm(
	ctx context.Context,
	userID int64,
	realm enum.Realm,
	now time.Time,
) ([]service.Session, error) {
	q := queriesWithContext(ctx, r.queries)
	rows, err := q.SessionListByUserRealm(ctx, sqlc.SessionListByUserRealmParams{
		UserID: userID,
		Realm:  realm,
		Now:    now,
	})
	if err != nil {
		return nil, fmt.Errorf("session list by user realm: %w", err)
	}
	items := make([]service.Session, 0, len(rows))
	for _, row := range rows {
		items = append(items, mapSessionRow(row))
	}
	return items, nil
}

func (r *SessionRepository) Touch(ctx context.Context, identify []byte, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionTouch(ctx, sqlc.SessionTouchParams{
		Identity:     identify,
		LastActiveAt: &now,
		UpdatedAt:    now,
	})
	if err != nil {
		return fmt.Errorf("session touch: %w", err)
	}
	return nil
}

func (r *SessionRepository) RevokeByID(ctx context.Context, id int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionRevokeByID(ctx, sqlc.SessionRevokeByIDParams{
		ID:        id,
		RevokedAt: &now,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("session revoke by id: %w", err)
	}
	return nil
}

func (r *SessionRepository) RevokeByIdentity(ctx context.Context, identity []byte, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionRevokeByIdentity(ctx, sqlc.SessionRevokeByIdentityParams{
		Identity:  identity,
		RevokedAt: &now,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("session revoke by identity: %w", err)
	}
	return nil
}

func (r *SessionRepository) RevokeByUserRealmApp(
	ctx context.Context,
	userID int64,
	realm enum.Realm,
	appID int64,
	now time.Time,
) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionRevokeByUserRealmApp(ctx, sqlc.SessionRevokeByUserRealmAppParams{
		UserID:    userID,
		Realm:     realm,
		AppID:     appID,
		RevokedAt: &now,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("session revoke by user realm app: %w", err)
	}
	return nil
}

func (r *SessionRepository) RevokeByApp(ctx context.Context, appID int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionRevokeByApp(ctx, sqlc.SessionRevokeByAppParams{
		AppID:     appID,
		RevokedAt: &now,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("session revoke by app: %w", err)
	}
	return nil
}

func (r *SessionRepository) RevokeAllByUser(ctx context.Context, userID int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionRevokeAllByUser(ctx, sqlc.SessionRevokeAllByUserParams{
		UserID:    userID,
		RevokedAt: &now,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("session revoke all by user: %w", err)
	}
	return nil
}

func (r *SessionRepository) DeleteExpiredOrRevoked(ctx context.Context, expiredBefore time.Time, revokedBefore *time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.SessionDeleteExpiredOrRevoked(ctx, sqlc.SessionDeleteExpiredOrRevokedParams{
		ExpiredBefore: expiredBefore,
		RevokedBefore: revokedBefore,
	})
	if err != nil {
		return fmt.Errorf("session delete expired or revoked: %w", err)
	}
	return nil
}

func mapSessionRow(row sqlc.Session) service.Session {
	return service.Session{
		ID:           row.ID,
		Realm:        row.Realm,
		AppID:        row.AppID,
		UserID:       row.UserID,
		Identity:     row.Identity,
		AuthMethod:   row.AuthMethod,
		IP:           row.Ip,
		UserAgent:    row.UserAgent,
		LastActiveAt: row.LastActiveAt,
		ExpiresAt:    row.ExpiresAt,
		RevokedAt:    row.RevokedAt,
		CreatedAt:    row.CreatedAt,
		UpdatedAt:    row.UpdatedAt,
	}
}
