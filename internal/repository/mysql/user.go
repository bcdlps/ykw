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

	mysqldriver "github.com/go-sql-driver/mysql"
)

type UserRepository struct {
	queries   *sqlc.Queries
	txManager *db.TxManager
}

func NewUserRepository(txManager *db.TxManager) (*UserRepository, error) {
	if txManager == nil || txManager.Queries() == nil {
		return nil, errors.New("repository: txManager is nil")
	}
	return &UserRepository{
		queries:   txManager.Queries(),
		txManager: txManager,
	}, nil
}

func newUserRepositoryWithQueries(q *sqlc.Queries, txManager *db.TxManager) *UserRepository {
	return &UserRepository{
		queries:   q,
		txManager: txManager,
	}
}

var _ service.UserRepository = (*UserRepository)(nil)

func (r *UserRepository) WithinTx(
	ctx context.Context,
	opts *service.TxOptions,
	fn func(ctx context.Context, txRepo service.UserRepository) error,
) error {
	return r.txManager.WithinTransaction(ctx, toSQLTxOptions(opts), func(txCtx context.Context, q *sqlc.Queries) error {
		return fn(txCtx, newUserRepositoryWithQueries(q, r.txManager))
	})
}

func (r *UserRepository) Create(ctx context.Context, params service.CreateUserParams) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.UserCreate(ctx, sqlc.UserCreateParams{
		Uuid:         params.UUID,
		Username:     params.Username,
		Email:        params.Email,
		PasswordHash: params.PasswordHash,
		Status:       params.Status,
		IsAdmin:      params.IsAdmin,
		CreatedAt:    params.Now,
		UpdatedAt:    params.Now,
	})
	if err != nil {
		var mysqlErr *mysqldriver.MySQLError
		if errors.As(err, &mysqlErr) && mysqlErr.Number == 1062 {
			return fmt.Errorf("user create conflict: %w", service.ErrUserAlreadyExists)
		}
		return fmt.Errorf("user create: %w", err)
	}
	return nil
}

func (r *UserRepository) Get(ctx context.Context, id int64) (service.User, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.UserGet(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.User{}, service.ErrUserNotFound
		}
		return service.User{}, fmt.Errorf("user get by id: %w", err)
	}
	return mapUserRow(row.ID, row.Uuid, row.Username, row.Email, row.PasswordHash, row.Status, row.IsAdmin, row.LastLoginAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *UserRepository) GetByName(ctx context.Context, username string) (service.User, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.UserGetByName(ctx, username)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.User{}, service.ErrUserNotFound
		}
		return service.User{}, fmt.Errorf("user get by name: %w", err)
	}
	return mapUserRow(row.ID, row.Uuid, row.Username, row.Email, row.PasswordHash, row.Status, row.IsAdmin, row.LastLoginAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *UserRepository) GetByEmail(ctx context.Context, email string) (service.User, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.UserGetByEmail(ctx, email)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.User{}, service.ErrUserNotFound
		}
		return service.User{}, fmt.Errorf("user get by email: %w", err)
	}
	return mapUserRow(row.ID, row.Uuid, row.Username, row.Email, row.PasswordHash, row.Status, row.IsAdmin, row.LastLoginAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *UserRepository) GetByUUID(ctx context.Context, id []byte) (service.User, error) {
	q := queriesWithContext(ctx, r.queries)
	row, err := q.UserGetByUUID(ctx, id)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return service.User{}, service.ErrUserNotFound
		}
		return service.User{}, fmt.Errorf("user get by uuid: %w", err)
	}
	return mapUserRow(row.ID, row.Uuid, row.Username, row.Email, row.PasswordHash, row.Status, row.IsAdmin, row.LastLoginAt, row.CreatedAt, row.UpdatedAt), nil
}

func (r *UserRepository) CheckDuplicate(ctx context.Context, username, email string, excludeID int64) (bool, error) {
	q := queriesWithContext(ctx, r.queries)
	exists, err := q.UserCheckDuplicate(ctx, sqlc.UserCheckDuplicateParams{
		Username:  username,
		Email:     email,
		ExcludeID: excludeID,
	})
	if err != nil {
		return false, fmt.Errorf("user check duplicate: %w", err)
	}
	return exists, nil
}

func (r *UserRepository) List(ctx context.Context, limit, offset int32) ([]service.User, error) {
	q := queriesWithContext(ctx, r.queries)
	rows, err := q.UserList(ctx, sqlc.UserListParams{
		Limit:  limit,
		Offset: offset,
	})
	if err != nil {
		return nil, fmt.Errorf("user list: %w", err)
	}
	items := make([]service.User, 0, len(rows))
	for _, row := range rows {
		items = append(items, service.User{
			ID:          row.ID,
			UUID:        row.Uuid,
			Username:    row.Username,
			Email:       row.Email,
			Status:      row.Status,
			IsAdmin:     row.IsAdmin,
			LastLoginAt: row.LastLoginAt,
			CreatedAt:   row.CreatedAt,
			UpdatedAt:   row.UpdatedAt,
		})
	}
	return items, nil
}

func (r *UserRepository) Count(ctx context.Context) (int64, error) {
	q := queriesWithContext(ctx, r.queries)
	total, err := q.UserCount(ctx)
	if err != nil {
		return 0, fmt.Errorf("user count: %w", err)
	}
	return total, nil
}

func (r *UserRepository) UpdateLastLogin(ctx context.Context, id int64, at time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.UserUpdateLastLogin(ctx, sqlc.UserUpdateLastLoginParams{
		ID:          id,
		LastLoginAt: &at,
		UpdatedAt:   at,
	})
	if err != nil {
		return fmt.Errorf("user update last login: %w", err)
	}
	return nil
}

func (r *UserRepository) UpdatePassword(ctx context.Context, id int64, passwordHash []byte, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.UserUpdatePassword(ctx, sqlc.UserUpdatePasswordParams{
		ID:           id,
		PasswordHash: passwordHash,
		UpdatedAt:    now,
	})
	if err != nil {
		return fmt.Errorf("user update password: %w", err)
	}
	return nil
}

func (r *UserRepository) UpdateStatus(ctx context.Context, id int64, status bool, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.UserUpdateStatus(ctx, sqlc.UserUpdateStatusParams{
		ID:        id,
		Status:    status,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("user update status: %w", err)
	}
	return nil
}

func (r *UserRepository) SoftDelete(ctx context.Context, id int64, now time.Time) error {
	q := queriesWithContext(ctx, r.queries)
	err := q.UserSoftDelete(ctx, sqlc.UserSoftDeleteParams{
		ID:        id,
		DeletedAt: &now,
		UpdatedAt: now,
	})
	if err != nil {
		return fmt.Errorf("user soft delete: %w", err)
	}
	return nil
}

func (r *UserRepository) DisableAndRevokeAll(ctx context.Context, id int64, now time.Time) error {
	return r.txManager.WithinTransaction(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		if err := q.UserUpdateStatus(txCtx, sqlc.UserUpdateStatusParams{
			ID:        id,
			Status:    false,
			UpdatedAt: now,
		}); err != nil {
			return fmt.Errorf("disable user: %w", err)
		}
		return revokeAllByUserWithQueries(txCtx, q, id, now)
	})
}

func (r *UserRepository) SoftDeleteAndRevokeAll(ctx context.Context, id int64, now time.Time) error {
	return r.txManager.WithinTransaction(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		if err := q.UserSoftDelete(txCtx, sqlc.UserSoftDeleteParams{
			ID:        id,
			DeletedAt: &now,
			UpdatedAt: now,
		}); err != nil {
			return fmt.Errorf("soft delete user: %w", err)
		}
		return revokeAllByUserWithQueries(txCtx, q, id, now)
	})
}

func revokeAllByUserWithQueries(ctx context.Context, q *sqlc.Queries, userID int64, now time.Time) error {
	if err := q.RefreshTokenRevokeAllByUser(ctx, sqlc.RefreshTokenRevokeAllByUserParams{
		UserID:    userID,
		RevokedAt: &now,
	}); err != nil {
		return fmt.Errorf("revoke user refresh tokens: %w", err)
	}
	if err := q.SessionRevokeAllByUser(ctx, sqlc.SessionRevokeAllByUserParams{
		UserID:    userID,
		RevokedAt: &now,
	}); err != nil {
		return fmt.Errorf("revoke user sessions: %w", err)
	}
	return nil
}

func mapUserRow(
	id int64,
	uid []byte,
	username, email string,
	passwordHash []byte,
	status, isAdmin bool,
	lastLoginAt *time.Time,
	createdAt, updatedAt time.Time,
) service.User {
	return service.User{
		ID:           id,
		UUID:         uid,
		Username:     username,
		Email:        email,
		PasswordHash: passwordHash,
		Status:       status,
		IsAdmin:      isAdmin,
		LastLoginAt:  lastLoginAt,
		CreatedAt:    createdAt,
		UpdatedAt:    updatedAt,
	}
}
