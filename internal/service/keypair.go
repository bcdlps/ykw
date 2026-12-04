package service

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/pkg/cryptoutil"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"
)

var (
	ErrKeypairNotFound  = errors.New("keypair not found")
	ErrKeypairNoActive  = errors.New("no active keypair found")
	ErrKeypairInvalidOp = errors.New("invalid keypair operation")
)

type Keypair struct {
	ID          int64
	AppID       int64
	KID         []byte
	Algorithm   enum.KeypairAlgorithm
	PublicKey   string
	PrivateKey  []byte
	Status      enum.KeypairStatus
	ActivatedAt time.Time
	RetiredAt   *time.Time
	CreatedAt   time.Time
	UpdatedAt   time.Time
}

type CreateKeypairParams struct {
	AppID       int64
	KID         []byte
	Algorithm   enum.KeypairAlgorithm
	PublicKey   string
	PrivateKey  []byte
	Status      enum.KeypairStatus
	ActivatedAt time.Time
	Now         time.Time
}

type KeypairRepository interface {
	WithinTx(ctx context.Context, opts *TxOptions, fn func(ctx context.Context, txRepo KeypairRepository) error) error
	Create(ctx context.Context, params CreateKeypairParams) error
	Get(ctx context.Context, id int64) (Keypair, error)
	GetByKID(ctx context.Context, kid []byte) (Keypair, error)
	GetActiveByApp(ctx context.Context, appID int64, activeStatus enum.KeypairStatus) (Keypair, error)
	ExistsActiveByApp(ctx context.Context, appID int64, activeStatus enum.KeypairStatus) (bool, error)
	CountByAppStatus(ctx context.Context, appID int64, status enum.KeypairStatus) (int64, error)
	List(ctx context.Context, page, perPage int32) ([]Keypair, int64, error)
	ListByApp(ctx context.Context, appID int64) ([]Keypair, error)
	ListActiveOrGrace(ctx context.Context, appID int64, activeStatus, graceStatus enum.KeypairStatus, now time.Time) ([]Keypair, error)
	Retire(ctx context.Context, id int64, retiredStatus enum.KeypairStatus, retiredAt, now time.Time) error
	Rotate(ctx context.Context, appID int64, next CreateKeypairParams, graceStatus, retiredStatus enum.KeypairStatus, now time.Time) error
}

type KeypairService struct {
	repo KeypairRepository
}

func NewKeypairService(repo KeypairRepository) *KeypairService {
	return &KeypairService{repo: repo}
}

func (s *KeypairService) Create(
	ctx context.Context,
	appID int64,
	algorithm enum.KeypairAlgorithm,
) error {
	kp, err := cryptoutil.GenerateRSAKeypair([]byte(conf.Get().Crypto.MasterKey))
	if err != nil {
		return errors.New("create failed")
	}

	now := time.Now()

	exists, err := s.repo.ExistsActiveByApp(ctx, appID, enum.KeypairStatusActive)
	if err != nil {
		slog.Error("[Keypair Create] check active keypair failed", "app_id", appID, "err", err)
		return fmt.Errorf("check active keypair: %w", err)
	}

	nextParams := CreateKeypairParams{
		AppID:       appID,
		KID:         kp.Kid[:],
		Algorithm:   algorithm,
		PublicKey:   kp.PubPEM,
		PrivateKey:  []byte(kp.EncryptedPrivBase64),
		Status:      enum.KeypairStatusActive,
		ActivatedAt: now,
		Now:         now,
	}

	if !exists {
		err = s.repo.Create(ctx, nextParams)
		if err != nil {
			slog.Error("[Keypair Create] initial create failed", "app_id", appID, "err", err)
			return fmt.Errorf("create initial keypair: %w", err)
		}
		return nil
	}

	err = s.repo.Rotate(
		ctx,
		appID,
		nextParams,
		enum.KeypairStatusGrace,
		enum.KeypairStatusRetired,
		now,
	)
	if err != nil {
		slog.Error("[Keypair Create] rotate keypair failed", "app_id", appID, "err", err)
		return fmt.Errorf("rotate keypair: %w", err)
	}

	return nil
}

type KeypairInfoResp struct {
	ID          int64                 `json:"id"`
	AppID       int64                 `json:"app_id"`
	KID         []byte                `json:"kid"`
	Algorithm   enum.KeypairAlgorithm `json:"algorithm"`
	PublicKey   string                `json:"public_key"`
	Status      enum.KeypairStatus    `json:"status"`
	ActivatedAt time.Time             `json:"activated_at"`
	RetiredAt   *time.Time            `json:"retired_at"`
	CreatedAt   time.Time             `json:"created_at"`
	UpdatedAt   time.Time             `json:"updated_at"`
}

func (s *KeypairService) Info(ctx context.Context, id int64) (*KeypairInfoResp, error) {
	info, err := s.repo.Get(ctx, id)
	if err != nil {
		return nil, err
	}
	return &KeypairInfoResp{
		ID:          info.ID,
		AppID:       info.AppID,
		KID:         info.KID,
		Algorithm:   info.Algorithm,
		PublicKey:   info.PublicKey,
		Status:      info.Status,
		ActivatedAt: info.ActivatedAt,
		RetiredAt:   info.RetiredAt,
		CreatedAt:   info.CreatedAt,
		UpdatedAt:   info.UpdatedAt,
	}, nil
}

type KeypairListRespItem struct {
	ID          int64                 `json:"id"`
	AppID       int64                 `json:"app_id"`
	KID         []byte                `json:"kid"`
	Algorithm   enum.KeypairAlgorithm `json:"algorithm"`
	PublicKey   string                `json:"public_key"`
	Status      enum.KeypairStatus    `json:"status"`
	ActivatedAt time.Time             `json:"activated_at"`
	RetiredAt   *time.Time            `json:"retired_at"`
	CreatedAt   time.Time             `json:"created_at"`
	UpdatedAt   time.Time             `json:"updated_at"`
}

func (s *KeypairService) List(ctx context.Context, page, perPage int32) ([]KeypairListRespItem, int64, error) {
	list, count, err := s.repo.List(ctx, page, perPage)
	if err != nil {
		return nil, 0, err
	}

	items := make([]KeypairListRespItem, 0, len(list))
	for _, row := range list {
		items = append(items, KeypairListRespItem{
			ID:          row.ID,
			AppID:       row.AppID,
			KID:         row.KID,
			Algorithm:   row.Algorithm,
			PublicKey:   row.PublicKey,
			Status:      row.Status,
			ActivatedAt: row.ActivatedAt,
			RetiredAt:   row.RetiredAt,
			CreatedAt:   row.CreatedAt,
			UpdatedAt:   row.UpdatedAt,
		})
	}

	return items, count, nil
}

func (s *KeypairService) Retire(ctx context.Context, id int64) error {
	now := time.Now()
	err := s.repo.Retire(ctx, id, enum.KeypairStatusRetired, now, now)
	if err != nil {
		slog.Error("[Keypair Retire] retire failed", "keypair_id", id, "err", err)
		return fmt.Errorf("retire keypair: %w", err)
	}
	return nil
}
