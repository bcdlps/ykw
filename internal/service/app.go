package service

import (
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/enum"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"
)

var (
	ErrAppNotFound  = errors.New("app not found")
	ErrAppDuplicate = errors.New("app already exists")
	ErrAppDisabled  = errors.New("app disabled")
)

type App struct {
	ID               int64
	ClientID         string
	ClientSecretHash []byte
	Name             string
	Type             enum.AppType
	Status           bool
	RedirectURIs     json.RawMessage
	CreatedAt        time.Time
	UpdatedAt        time.Time
	DeletedAt        *time.Time
}

type CreateAppParams struct {
	ClientID         string
	ClientSecretHash []byte
	Name             string
	Type             enum.AppType
	Status           bool
	RedirectURIs     json.RawMessage
	Now              time.Time
}

type UpdateAppParams struct {
	ID           int64
	Name         string
	Type         enum.AppType
	Status       bool
	RedirectURIs json.RawMessage
	Now          time.Time
}

type AppRepository interface {
	Tx(ctx context.Context, opts *sql.TxOptions, fn func(ctx context.Context, q *sqlc.Queries) error) error
	Create(ctx context.Context, params CreateAppParams) error
	Get(ctx context.Context, id int64) (App, error)
	GetByClientID(ctx context.Context, clientID string) (App, error)
	CheckDuplicate(ctx context.Context, clientID string, excludeID int64) (bool, error)
	List(ctx context.Context, limit, offset int32) ([]App, error)
	Count(ctx context.Context) (int64, error)
	Update(ctx context.Context, params UpdateAppParams) error
	UpdateStatus(ctx context.Context, id int64, status bool, now time.Time) error
	UpdateSecret(ctx context.Context, id int64, secretHash []byte, now time.Time) error
	SoftDelete(ctx context.Context, id int64, now time.Time) error
	DisableAndRevokeSessions(ctx context.Context, id int64, now time.Time) error
	SoftDeleteAndRevokeSessions(ctx context.Context, id int64, now time.Time) error
}

type AppService struct {
	repo AppRepository
}

func NewAppService(repo AppRepository) *AppService {
	return &AppService{repo: repo}
}
