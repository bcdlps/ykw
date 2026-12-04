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
	List(ctx context.Context, limit, offset int32) ([]App, int64, error)
	Count(ctx context.Context) (int64, error)
	Update(ctx context.Context, params UpdateAppParams) error
	UpdateStatus(ctx context.Context, id int64, status bool, now time.Time) error
	UpdateSecret(ctx context.Context, id int64, secretHash []byte, now time.Time) error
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

type AppInfoResp struct {
	ID           int64          `json:"id"`
	ClientID     string         `json:"client_id"`
	Name         string         `json:"name"`
	Type         enum.AppType   `json:"type"`
	Status       bool           `json:"status"`
	RedirectUris jsontext.Value `json:"redirect_uris"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

func (s *AppService) Info(ctx context.Context, id int64) (*AppInfoResp, error) {
	info, err := s.repo.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	return &AppInfoResp{
		ID:           info.ID,
		ClientID:     info.ClientID,
		Name:         info.Name,
		Type:         info.Type,
		Status:       info.Status,
		RedirectUris: info.RedirectUris,
		CreatedAt:    info.CreatedAt,
		UpdatedAt:    info.UpdatedAt,
	}, nil
}

type AppListRespItem struct {
	ID           int64          `json:"id"`
	ClientID     string         `json:"client_id"`
	Name         string         `json:"name"`
	Type         enum.AppType   `json:"type"`
	Status       bool           `json:"status"`
	RedirectUris jsontext.Value `json:"redirect_uris"`
	CreatedAt    time.Time      `json:"created_at"`
	UpdatedAt    time.Time      `json:"updated_at"`
}

func (s *AppService) List(ctx context.Context, page, perPage int32) ([]AppListRespItem, int64, error) {
	list, count, err := s.repo.List(ctx, page, perPage)
	if err != nil {
		return nil, 0, err
	}

	items := make([]AppListRespItem, 0, len(list))
	for _, row := range list {
		items = append(items, AppListRespItem{
			ID:           row.ID,
			ClientID:     row.ClientID,
			Name:         row.Name,
			Type:         row.Type,
			Status:       row.Status,
			RedirectUris: row.RedirectUris,
			CreatedAt:    row.CreatedAt,
		})
	}

	return items, count, nil
}

func (s *AppService) Update(ctx context.Context, id int64, clientID string, name string, appType enum.AppType, redirectUris jsontext.Value) error {
	exists, err := s.repo.CheckDuplicate(ctx, clientID, id)
	if err != nil {
		slog.Error("[App Update] check duplicate failed", "client_id", clientID, "app_id", id, "err", err)
		return fmt.Errorf("check app duplicate: %w", err)
	}
	if exists {
		return ErrAppDuplicate
	}

	currentApp, err := s.repo.Get(ctx, id)
	if err != nil {
		return err
	}

	now := time.Now()
	err = s.repo.WithinTx(ctx, nil, func(txCtx context.Context, txRepo AppRepository) error {
		err := txRepo.Update(txCtx, UpdateAppParams{
			ID:           id,
			Name:         name,
			Type:         appType,
			Status:       currentApp.Status,
			RedirectURIs: redirectUris,
			Now:          now,
		})
		if err != nil {
			return fmt.Errorf("update app info: %w", err)
		}

		if currentApp.Type != appType {
			if appType == enum.AppTypePublic {
				if err := txRepo.UpdateSecret(txCtx, id, nil, now); err != nil {
					return fmt.Errorf("clear secret for public app: %w", err)
				}
			} else if appType == enum.AppTypeConfidential && len(currentApp.ClientSecretHash) == 0 {
				plainSecret := random.MustAlphanumeric(64)
				secretHash := hashutil.Sum256([]byte(plainSecret))
				if err := txRepo.UpdateSecret(txCtx, id, secretHash, now); err != nil {
					return fmt.Errorf("generate secret for confidential app: %w", err)
				}
			}
		}

		return nil
	})

	if err != nil {
		slog.Error("[App Update] transaction failed", "app_id", id, "err", err)
		return err
	}

	return nil
}

func (s *AppService) UpdateStatus(ctx context.Context, id int64, status bool) error {
	now := time.Now()

	if !status {
		err := s.repo.WithinTx(ctx, nil, func(txCtx context.Context, txRepo AppRepository) error {
			return txRepo.DisableAndRevokeSessions(txCtx, id, now)
		})
		if err != nil {
			slog.Error("[App UpdateStatus] disable and revoke sessions failed", "app_id", id, "err", err)
			return fmt.Errorf("disable and revoke sessions: %w", err)
		}
		return nil
	}

	err := s.repo.UpdateStatus(ctx, id, status, now)
	if err != nil {
		slog.Error("[App UpdateStatus] update status failed", "app_id", id, "err", err)
		return fmt.Errorf("update status: %w", err)
	}

	return nil
}

type AppUpdateSecretResp struct {
	ClientSecret string `json:"client_secret"`
}

func (s *AppService) UpdateSecret(ctx context.Context, id int64) (*AppUpdateSecretResp, error) {
	app, err := s.repo.Get(ctx, id)
	if err != nil {
		return nil, err
	}

	if app.Type != enum.AppTypeConfidential {
		return nil, errors.New("only confidential apps can update secret")
	}

	plainSecret := random.MustAlphanumeric(64)
	secretHash := hashutil.Sum256([]byte(plainSecret))
	now := time.Now()

	err = s.repo.UpdateSecret(ctx, id, secretHash, now)
	if err != nil {
		slog.Error("[App UpdateSecret] update secret failed", "app_id", id, "err", err)
		return nil, fmt.Errorf("update secret: %w", err)
	}

	return &AppUpdateSecretResp{
		ClientSecret: plainSecret,
	}, nil
}

func (s *AppService) Delete(ctx context.Context, id int64) error {
	now := time.Now()

	err := s.repo.WithinTx(ctx, nil, func(txCtx context.Context, txRepo AppRepository) error {
		return txRepo.SoftDeleteAndRevokeSessions(txCtx, id, now)
	})
	if err != nil {
		slog.Error("[App Delete] soft delete and revoke sessions failed", "app_id", id, "err", err)
		return fmt.Errorf("delete app: %w", err)
	}

	return nil
}
