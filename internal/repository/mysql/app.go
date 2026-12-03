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

var _ service.AppRepository = (*AppRepository)(nil)

func (r *AppRepository) Tx(
	ctx context.Context,
	opts *sql.TxOptions,
	fn func(ctx context.Context, q *sqlc.Queries) error,
) error {
	return r.txManager.WithinTransaction(ctx, opts, fn)
}

func (r *AppRepository) Create(ctx context.Context, params service.CreateAppParams) error {
	err := r.queries.AppCreate(ctx, sqlc.AppCreateParams{
		ClientID:         params.ClientID,
		ClientSecretHash: params.ClientSecretHash,
		Name:             params.Name,
		Type:             params.Type,
		Status:           params.Status,
		RedirectUris:     params.RedirectURIs,
		CreatedAt:        params.Now,
		UpdatedAt:        params.Now,
	})
	if err != nil {
		return fmt.Errorf("app create: %w", err)
	}
	return nil
}

func (r *AppRepository) Get(ctx context.Context, id int64) (service.App, error) {
	row, err := r.queries.AppGet(ctx, id)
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
		RedirectURIs:     row.RedirectUris,
		CreatedAt:        row.CreatedAt,
		UpdatedAt:        row.UpdatedAt,
	}, nil
}

func (r *AppRepository) GetByClientID(ctx context.Context, clientID string) (service.App, error) {
	row, err := r.queries.AppGetByClientID(ctx, clientID)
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
		RedirectURIs:     row.RedirectUris,
		CreatedAt:        row.CreatedAt,
		UpdatedAt:        row.UpdatedAt,
	}, nil
}

func (r *AppRepository) CheckDuplicate(ctx context.Context, clientID string, excludeID int64) (bool, error) {
	exists, err := r.queries.AppCheckDuplicate(ctx, sqlc.AppCheckDuplicateParams{
		ClientID:  clientID,
		ExcludeID: excludeID,
	})
	if err != nil {
		return false, fmt.Errorf("app check duplicate: %w", err)
	}
	return exists, nil
}

func (r *AppRepository) List(ctx context.Context, limit, offset int32) ([]service.App, error) {
	rows, err := r.queries.AppList(ctx, sqlc.AppListParams{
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
			RedirectURIs: row.RedirectUris,
			CreatedAt:    row.CreatedAt,
			UpdatedAt:    row.UpdatedAt,
		})
	}
	return items, nil
}

func (r *AppRepository) Count(ctx context.Context) (int64, error) {
	total, err := r.queries.AppCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("app count: %w", err)
	}
	return total, nil
}

func (r *AppRepository) Update(ctx context.Context, params service.UpdateAppParams) error {
	err := r.queries.AppUpdate(ctx, sqlc.AppUpdateParams{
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
	err := r.queries.AppUpdateStatus(ctx, sqlc.AppUpdateStatusParams{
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
	err := r.queries.AppUpdateSecret(ctx, sqlc.AppUpdateSecretParams{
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
	err := r.queries.AppSoftDelete(ctx, sqlc.AppSoftDeleteParams{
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
	return r.txManager.WithinTransaction(ctx, nil, func(ctx context.Context, q *sqlc.Queries) error {
		if err := q.AppUpdateStatus(ctx, sqlc.AppUpdateStatusParams{
			Status:    false,
			UpdatedAt: now,
			ID:        id,
		}); err != nil {
			return fmt.Errorf("disable app: %w", err)
		}
		return revokeByAppWithQueries(ctx, q, id, now)
	})
}

func (r *AppRepository) SoftDeleteAndRevokeSessions(ctx context.Context, id int64, now time.Time) error {
	return r.txManager.WithinTransaction(ctx, nil, func(ctx context.Context, q *sqlc.Queries) error {
		if err := q.AppSoftDelete(ctx, sqlc.AppSoftDeleteParams{
			DeletedAt: &now,
			UpdatedAt: now,
			ID:        id,
		}); err != nil {
			return fmt.Errorf("soft delete app: %w", err)
		}
		return revokeByAppWithQueries(ctx, q, id, now)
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
