package mysql

import (
	"bcdlps/ykw/internal/db"
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/internal/repository"
	"bcdlps/ykw/internal/service"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"
)

type KeypairRepository struct {
	queries   *sqlc.Queries
	txManager *db.TxManager
}

func NewKeypairRepository(txManager *db.TxManager) (*KeypairRepository, error) {
	if txManager == nil || txManager.Queries() == nil {
		return nil, errors.New("repository: txManager is nil")
	}
	return &KeypairRepository{
		queries:   txManager.Queries(),
		txManager: txManager,
	}, nil
}

func newKeypairRepositoryWithQueries(q *sqlc.Queries, txManager *db.TxManager) *KeypairRepository {
	return &KeypairRepository{
		queries:   q,
		txManager: txManager,
	}
}

var _ service.KeypairRepository = (*KeypairRepository)(nil)

func (r *KeypairRepository) WithinTx(
	ctx context.Context,
	opts *service.TxOptions,
	fn func(ctx context.Context, txRepo service.KeypairRepository) error,
) error {
	return r.txManager.WithinTransaction(ctx, toSQLTxOptions(opts), func(txCtx context.Context, q *sqlc.Queries) error {
		return fn(txCtx, newKeypairRepositoryWithQueries(q, r.txManager))
	})
}

func (r *KeypairRepository) Create(ctx context.Context, params service.CreateKeypairParams) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.KeypairCreate(ctx, sqlc.KeypairCreateParams{
		AppID:       params.AppID,
		Kid:         params.KID,
		Algorithm:   params.Algorithm,
		PublicKey:   params.PublicKey,
		PrivateKey:  params.PrivateKey,
		Status:      params.Status,
		ActivatedAt: params.ActivatedAt,
		CreatedAt:   params.Now,
		UpdatedAt:   params.Now,
	})
	if err != nil {
		return fmt.Errorf("keypair create: %w", err)
	}
	return nil
}

func (r *KeypairRepository) Get(ctx context.Context, id int64) (service.Keypair, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.KeypairGetByID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.Keypair{}, service.ErrKeypairNotFound
		}
		return service.Keypair{}, fmt.Errorf("keypair get by id: %w", err)
	}
	return mapKeypairRow(row.ID, row.AppID, row.Kid, row.Algorithm, row.PublicKey, row.PrivateKey, row.Status, row.ActivatedAt, row.RetiredAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *KeypairRepository) GetByKID(ctx context.Context, kid []byte) (service.Keypair, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.KeypairGetByKID(ctx, kid)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.Keypair{}, service.ErrKeypairNotFound
		}
		return service.Keypair{}, fmt.Errorf("keypair get by kid: %w", err)
	}
	return mapKeypairRow(row.ID, row.AppID, row.Kid, row.Algorithm, row.PublicKey, row.PrivateKey, row.Status, row.ActivatedAt, row.RetiredAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *KeypairRepository) GetActiveByApp(
	ctx context.Context,
	appID int64,
	activeStatus enum.KeypairStatus,
) (service.Keypair, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.KeypairGetActiveByApp(ctx, sqlc.KeypairGetActiveByAppParams{
		AppID:        appID,
		ActiveStatus: activeStatus,
	})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.Keypair{}, service.ErrKeypairNoActive
		}
		return service.Keypair{}, fmt.Errorf("keypair get active by app: %w", err)
	}
	return mapKeypairRow(row.ID, row.AppID, row.Kid, row.Algorithm, row.PublicKey, row.PrivateKey, row.Status, row.ActivatedAt, row.RetiredAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *KeypairRepository) ExistsActiveByApp(
	ctx context.Context,
	appID int64,
	activeStatus enum.KeypairStatus,
) (bool, error) {
	q := queriesWithContext(ctx, r.queries)
	exists, err := q.KeypairExistsActiveByApp(ctx, sqlc.KeypairExistsActiveByAppParams{
		AppID:        appID,
		ActiveStatus: activeStatus,
	})
	if err != nil {
		return false, fmt.Errorf("keypair exists active by app: %w", err)
	}
	return exists, nil
}

func (r *KeypairRepository) CountByAppStatus(
	ctx context.Context,
	appID int64,
	status enum.KeypairStatus,
) (int64, error) {
	q := queriesWithContext(ctx, r.queries)
	total, err := q.KeypairCountByAppStatus(ctx, sqlc.KeypairCountByAppStatusParams{
		AppID:  appID,
		Status: status,
	})
	if err != nil {
		return 0, fmt.Errorf("keypair count by app status: %w", err)
	}
	return total, nil
}

func (r *KeypairRepository) List(ctx context.Context, page, perPage int32) ([]service.Keypair, int64, error) {
	q := queriesWithContext(ctx, r.queries)

	total, err := q.KeypairCount(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("keypair count: %w", err)
	}

	offset, limit := repository.Paginate(total, page, perPage)
	rows, err := q.KeypairList(ctx, sqlc.KeypairListParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return nil, 0, fmt.Errorf("keypair list: %w", err)
	}

	items := make([]service.Keypair, 0, len(rows))
	for _, row := range rows {
		items = append(items, service.Keypair{
			ID:          row.ID,
			AppID:       row.AppID,
			KID:         row.Kid,
			Algorithm:   row.Algorithm,
			PublicKey:   row.PublicKey,
			Status:      row.Status,
			ActivatedAt: row.ActivatedAt,
			RetiredAt:   row.RetiredAt,
			CreatedAt:   row.CreatedAt,
			UpdatedAt:   row.UpdatedAt,
		})
	}

	return items, total, nil
}

func (r *KeypairRepository) ListByApp(ctx context.Context, appID int64) ([]service.Keypair, error) {
	q := queriesWithContext(ctx, r.queries)
	rows, err := q.KeypairListByApp(ctx, appID)
	if err != nil {
		return nil, fmt.Errorf("keypair list by app: %w", err)
	}
	items := make([]service.Keypair, 0, len(rows))
	for _, row := range rows {
		items = append(items, service.Keypair{
			ID:          row.ID,
			AppID:       row.AppID,
			KID:         row.Kid,
			Algorithm:   row.Algorithm,
			PublicKey:   row.PublicKey,
			Status:      row.Status,
			ActivatedAt: row.ActivatedAt,
			RetiredAt:   row.RetiredAt,
			CreatedAt:   row.CreatedAt,
			UpdatedAt:   row.UpdatedAt,
		})
	}
	return items, nil
}

func (r *KeypairRepository) ListActiveOrGrace(
	ctx context.Context,
	appID int64,
	activeStatus, graceStatus enum.KeypairStatus,
	now time.Time,
) ([]service.Keypair, error) {
	q := queriesWithContext(ctx, r.queries)
	rows, err := q.KeypairListActiveOrGrace(ctx, sqlc.KeypairListActiveOrGraceParams{
		AppID:        appID,
		ActiveStatus: activeStatus,
		GraceStatus:  graceStatus,
		Now:          &now,
	})
	if err != nil {
		return nil, fmt.Errorf("keypair list active or grace: %w", err)
	}
	items := make([]service.Keypair, 0, len(rows))
	for _, row := range rows {
		items = append(items, service.Keypair{
			ID:          row.ID,
			AppID:       row.AppID,
			KID:         row.Kid,
			Algorithm:   row.Algorithm,
			PublicKey:   row.PublicKey,
			Status:      row.Status,
			ActivatedAt: row.ActivatedAt,
			RetiredAt:   row.RetiredAt,
		})
	}
	return items, nil
}

func (r *KeypairRepository) Retire(
	ctx context.Context,
	id int64,
	retiredStatus enum.KeypairStatus,
	retiredAt, now time.Time,
) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.KeypairRetire(ctx, sqlc.KeypairRetireParams{
		RetiredStatus: retiredStatus,
		RetiredAt:     &retiredAt,
		UpdatedAt:     now,
		ID:            id,
	})
	if err != nil {
		return fmt.Errorf("keypair retire: %w", err)
	}
	return nil
}

func (r *KeypairRepository) Rotate(
	ctx context.Context,
	appID int64,
	next service.CreateKeypairParams,
	graceStatus, retiredStatus enum.KeypairStatus,
	now time.Time,
) error {
	_ = retiredStatus
	return r.txManager.WithinTransaction(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		exists, err := q.KeypairExistsActiveByApp(txCtx, sqlc.KeypairExistsActiveByAppParams{
			AppID:        appID,
			ActiveStatus: enum.KeypairStatusActive,
		})
		if err != nil {
			return fmt.Errorf("check active keypair: %w", err)
		}
		if !exists {
			return service.ErrKeypairNoActive
		}

		if err := q.KeypairTransitionStatusByApp(txCtx, sqlc.KeypairTransitionStatusByAppParams{
			ToStatus:   graceStatus,
			RetiredAt:  nil,
			UpdatedAt:  now,
			AppID:      appID,
			FromStatus: enum.KeypairStatusActive,
		}); err != nil {
			return fmt.Errorf("transition active keypair to grace: %w", err)
		}

		if err := q.KeypairCreate(txCtx, sqlc.KeypairCreateParams{
			AppID:       appID,
			Kid:         next.KID,
			Algorithm:   next.Algorithm,
			PublicKey:   next.PublicKey,
			PrivateKey:  next.PrivateKey,
			Status:      enum.KeypairStatusActive,
			ActivatedAt: now,
			CreatedAt:   now,
			UpdatedAt:   now,
		}); err != nil {
			return fmt.Errorf("create new active keypair: %w", err)
		}

		return nil
	})
}

func mapKeypairRow(
	id, appID int64,
	kid []byte,
	algorithm enum.KeypairAlgorithm,
	publicKey string,
	privateKey []byte,
	status enum.KeypairStatus,
	activatedAt time.Time,
	retiredAt *time.Time,
	createdAt, updatedAt time.Time,
) service.Keypair {
	return service.Keypair{
		ID:          id,
		AppID:       appID,
		KID:         kid,
		Algorithm:   algorithm,
		PublicKey:   publicKey,
		PrivateKey:  privateKey,
		Status:      status,
		ActivatedAt: activatedAt,
		RetiredAt:   retiredAt,
		CreatedAt:   createdAt,
		UpdatedAt:   updatedAt,
	}
}
