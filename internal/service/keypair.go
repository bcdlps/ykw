package service

import (
	"bcdlps/ykw/internal/enum"
	"context"
	"errors"
	"time"

	"github.com/google/uuid"
)

var (
	ErrKeypairNotFound  = errors.New("keypair not found")
	ErrKeypairNoActive  = errors.New("no active keypair found")
	ErrKeypairInvalidOp = errors.New("invalid keypair operation")
)

type Keypair struct {
	ID          int64
	AppID       int64
	KID         uuid.UUID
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
	KID         uuid.UUID
	Algorithm   enum.KeypairAlgorithm
	PublicKey   string
	PrivateKey  []byte
	Status      enum.KeypairStatus
	ActivatedAt time.Time
	Now         time.Time
}

type KeypairRepository interface {
	Create(ctx context.Context, params CreateKeypairParams) error
	Get(ctx context.Context, id int64) (Keypair, error)
	GetByKID(ctx context.Context, kid uuid.UUID) (Keypair, error)
	GetActiveByApp(ctx context.Context, appID int64, activeStatus enum.KeypairStatus) (Keypair, error)
	ExistsActiveByApp(ctx context.Context, appID int64, activeStatus enum.KeypairStatus) (bool, error)
	CountByAppStatus(ctx context.Context, appID int64, status enum.KeypairStatus) (int64, error)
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
