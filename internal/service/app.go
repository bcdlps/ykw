package service

import (
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/pkg/hashutil"
	"bcdlps/ykw/pkg/random"
	"context"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"log/slog"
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
	RedirectUris     jsontext.Value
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
	RedirectUris     jsontext.Value
	Now              time.Time
}

type UpdateAppParams struct {
	ID           int64
	Name         string
	Type         enum.AppType
	Status       bool
	RedirectURIs jsontext.Value
	Now          time.Time
}

type AppRepository interface {
	WithinTx(ctx context.Context, opts *TxOptions, fn func(ctx context.Context, txRepo AppRepository) error) error
	Create(ctx context.Context, params CreateAppParams) (int64, error)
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
	repo    AppRepository
	keypair KeypairRepository
}

func NewAppService(repo AppRepository, keypair KeypairRepository) *AppService {
	return &AppService{repo: repo, keypair: keypair}
}

type AppCreateResp struct {
	ClientSecret string `json:"client_secret"`
}

func (s *AppService) Create(
	ctx context.Context,
	clientID string,
	name string,
	appType enum.AppType,
	redirectUris jsontext.Value,
) (*AppCreateResp, error) {
	exists, err := s.repo.CheckDuplicate(ctx, clientID, 0)
	if err != nil {
		slog.Error("[App Create] check duplicate failed", "client_id", clientID, "err", err)
		return nil, fmt.Errorf("check app duplicate: %w", err)
	}

	if exists {
		return nil, ErrAppDuplicate
	}

	var (
		clientSecret      []byte
		clientSecretPlain string
	)

	if appType == enum.AppTypeConfidential {
		clientSecretPlain = random.MustAlphanumeric(64)
		clientSecret = hashutil.Sum256([]byte(clientSecretPlain))
	}

	now := time.Now()
	var createdID int64
	err = s.repo.WithinTx(ctx, nil, func(txCtx context.Context, txRepo AppRepository) error {
		id, err := txRepo.Create(txCtx, CreateAppParams{
			ClientID:         clientID,
			ClientSecretHash: clientSecret,
			Name:             name,
			Type:             appType,
			Status:           true,
			RedirectUris:     redirectUris,
			Now:              now,
		})
		if err != nil {
			return fmt.Errorf("create app: %w", err)
		}

		createdID = id
		return nil
	})
	if err != nil {
		slog.Error("[App Create] save app failed", "client_id", clientID, "app_id", createdID, "err", err)
		return nil, err
	}

	return &AppCreateResp{
		ClientSecret: clientSecretPlain,
	}, nil
}

func (s *AppService) Info(ctx context.Context, id int64) {}

func (s *AppService) List(ctx context.Context, page, perPage int32) {}

func (s *AppService) Update(ctx context.Context, id int64) {}
