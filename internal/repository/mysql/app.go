package mysql

import (
	"bcdlps/ykw/internal/db"
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/service"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type AppRepository struct {
	queries   *sqlc.Queries
	txManager *db.TxManager
}

func NewAppRepository(txManager *db.TxManager) (*AppRepository, error) {
	if txManager == nil || txManager.Queries() == nil {
		return nil, errors.New("repository: txManager is nil")
	}
	return &AppRepository{
		queries:   txManager.Queries(),
		txManager: txManager,
	}, nil
}

func newAppRepositoryWithQueries(q *sqlc.Queries, txManager *db.TxManager) *AppRepository {
	return &AppRepository{
		queries:   q,
		txManager: txManager,
	}
}

var _ service.AppRepository = (*AppRepository)(nil)

func (r *AppRepository) WithinTx(
	ctx context.Context,
	opts *service.TxOptions,
	fn func(ctx context.Context, txRepo service.AppRepository) error,
) error {
	return r.txManager.WithinTransaction(ctx, toSQLTxOptions(opts), func(txCtx context.Context, q *sqlc.Queries) error {
		return fn(txCtx, newAppRepositoryWithQueries(q, r.txManager))
	})
}

func (r *AppRepository) Create(ctx context.Context, params service.CreateAppParams) (int64, error) {
	q := queriesWithContext(ctx, r.queries)
	id, err := q.AppCreate(ctx, sqlc.AppCreateParams{
		ClientID:         params.ClientID,
		ClientSecretHash: params.ClientSecretHash,
		Name:             params.Name,
		Type:             params.Type,
		Status:           params.Status,
		RedirectUris:     params.RedirectUris,
		CreatedAt:        params.Now,
		UpdatedAt:        params.Now,
	})
	if err != nil {
		return 0, fmt.Errorf("app create: %w", err)
	}
	return id, nil
}

func (r *AppRepository) Get(ctx context.Context, id int64) (service.App, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.AppGet(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.App{}, service.ErrAppNotFound
		}
		return service.App{}, fmt.Errorf("app get by id: %w", err)
	}
	return service.App{
		ID:               row.ID,
		ClientID:         row.ClientID,
		ClientSecretHash: row.ClientSecretHash,
		Name:             row.Name,
		Type:             row.Type,
		Status:           row.Status,
		RedirectUris:     row.RedirectUris,
		CreatedAt:        row.CreatedAt,
		UpdatedAt:        row.UpdatedAt,
	}, nil
}

func (r *AppRepository) GetByClientID(ctx context.Context, clientID string) (service.App, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.AppGetByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.App{}, service.ErrAppNotFound
		}
		return service.App{}, fmt.Errorf("app get by client id: %w", err)
	}
	return service.App{
		ID:               row.ID,
		ClientID:         row.ClientID,
		ClientSecretHash: row.ClientSecretHash,
		Name:             row.Name,
		Type:             row.Type,
		Status:           row.Status,
		RedirectUris:     row.RedirectUris,
		CreatedAt:        row.CreatedAt,
		UpdatedAt:        row.UpdatedAt,
	}, nil
}

func (r *AppRepository) CheckDuplicate(ctx context.Context, clientID string, excludeID int64) (bool, error) {
	q := queriesWithContext(ctx, r.queries)
	exists, err := q.AppCheckDuplicate(ctx, sqlc.AppCheckDuplicateParams{
		ClientID:  clientID,
		ExcludeID: excludeID,
	})
	if err != nil {
		return false, fmt.Errorf("app check duplicate: %w", err)
	}
	return exists, nil
}

func (r *AppRepository) List(ctx context.Context, limit, offset int32) ([]service.App, error) {
	q := queriesWithContext(ctx, r.queries)
	rows, err := q.AppList(ctx, sqlc.AppListParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return nil, fmt.Errorf("app list: %w", err)
	}
	items := make([]service.App, 0, len(rows))
	for _, row := range rows {
		items = append(items, service.App{
			ID:           row.ID,
			ClientID:     row.ClientID,
			Name:         row.Name,
			Type:         row.Type,
			Status:       row.Status,
			RedirectUris: row.RedirectUris,
			CreatedAt:    row.CreatedAt,
			UpdatedAt:    row.UpdatedAt,
		})
	}
	return items, nil
}

func (r *AppRepository) Count(ctx context.Context) (int64, error) {
	q := queriesWithContext(ctx, r.queries)
	total, err := q.AppCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("app count: %w", err)
	}
	return total, nil
}

func (r *AppRepository) Update(ctx context.Context, params service.UpdateAppParams) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.AppUpdate(ctx, sqlc.AppUpdateParams{
		Name:         params.Name,
		Type:         params.Type,
		Status:       params.Status,
		RedirectUris: params.RedirectURIs,
		UpdatedAt:    params.Now,
		ID:           params.ID,
	})
	if err != nil {
		return fmt.Errorf("app update: %w", err)
	}
	return nil
}

func (r *AppRepository) UpdateStatus(ctx context.Context, id int64, status bool, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.AppUpdateStatus(ctx, sqlc.AppUpdateStatusParams{
		Status:    status,
		UpdatedAt: now,
		ID:        id,
	})
	if err != nil {
		return fmt.Errorf("app update status: %w", err)
	}
	return nil
}

func (r *AppRepository) UpdateSecret(ctx context.Context, id int64, secretHash []byte, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.AppUpdateSecret(ctx, sqlc.AppUpdateSecretParams{
		ClientSecretHash: secretHash,
		UpdatedAt:        now,
		ID:               id,
	})
	if err != nil {
		return fmt.Errorf("app update secret: %w", err)
	}
	return nil
}

func (r *AppRepository) SoftDelete(ctx context.Context, id int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.AppSoftDelete(ctx, sqlc.AppSoftDeleteParams{
		DeletedAt: &now,
		UpdatedAt: now,
		ID:        id,
	})
	if err != nil {
		return fmt.Errorf("app soft delete: %w", err)
	}
	return nil
}

func (r *AppRepository) DisableAndRevokeSessions(ctx context.Context, id int64, now time.Time) error {
	return r.txManager.WithinTransaction(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		if err := q.AppUpdateStatus(txCtx, sqlc.AppUpdateStatusParams{
			Status:    false,
			UpdatedAt: now,
			ID:        id,
		}); err != nil {
			return fmt.Errorf("disable app: %w", err)
		}
		return revokeByAppWithQueries(txCtx, q, id, now)
	})
}

func (r *AppRepository) SoftDeleteAndRevokeSessions(ctx context.Context, id int64, now time.Time) error {
	return r.txManager.WithinTransaction(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		if err := q.AppSoftDelete(txCtx, sqlc.AppSoftDeleteParams{
			DeletedAt: &now,
			UpdatedAt: now,
			ID:        id,
		}); err != nil {
			return fmt.Errorf("soft delete app: %w", err)
		}
		return revokeByAppWithQueries(txCtx, q, id, now)
	})
}

func revokeByAppWithQueries(ctx context.Context, q *sqlc.Queries, appID int64, now time.Time) error {
	if err := q.RefreshTokenRevokeByApp(ctx, sqlc.RefreshTokenRevokeByAppParams{
		RevokedAt: &now,
		AppID:     appID,
	}); err != nil {
		return fmt.Errorf("revoke app refresh tokens: %w", err)
	}
	if err := q.SessionRevokeByApp(ctx, sqlc.SessionRevokeByAppParams{
		AppID:     appID,
		RevokedAt: &now,
		UpdatedAt: now,
	}); err != nil {
		return fmt.Errorf("revoke app sessions: %w", err)
	}
	return nil
}
