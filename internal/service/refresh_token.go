package service

import (
	"bcdlps/ykw/internal/enum"
	"context"
	"errors"
	"time"
)

var (
	ErrRefreshTokenNotFound = errors.New("refresh token not found")
	ErrRefreshTokenInvalid  = errors.New("refresh token invalid or expired")
	ErrRefreshTokenReused   = errors.New("refresh token reuse detected")
)

type RefreshToken struct {
	ID        int64
	Realm     enum.Realm
	AppID     int64
	UserID    int64
	SessionID int64
	JTI       []byte
	Identity  []byte
	ExpiresAt time.Time
	UsedAt    *time.Time
	RevokedAt *time.Time
	CreatedAt time.Time
}

type CreateRefreshTokenParams struct {
	Realm     enum.Realm
	AppID     int64
	UserID    int64
	SessionID int64
	JTI       []byte
	Identity  []byte
	ExpiresAt time.Time
	Now       time.Time
}

type RefreshTokenRepository interface {
	WithinTx(ctx context.Context, opts *TxOptions, fn func(ctx context.Context, txRepo RefreshTokenRepository) error) error
	Create(ctx context.Context, params CreateRefreshTokenParams) error
	Get(ctx context.Context, id int64) (RefreshToken, error)
	GetByIdentity(ctx context.Context, identity []byte) (RefreshToken, error)
	GetByJTI(ctx context.Context, jti []byte) (RefreshToken, error)
	MarkUsed(ctx context.Context, id int64, usedAt, now time.Time) (int64, error)
	RevokeByID(ctx context.Context, id int64, now time.Time) error
	RevokeBySession(ctx context.Context, sessionID int64, now time.Time) error
	RevokeByUserRealmApp(ctx context.Context, userID int64, realm enum.Realm, appID int64, now time.Time) error
	RevokeByApp(ctx context.Context, appID int64, now time.Time) error
	RevokeAllByUser(ctx context.Context, userID int64, now time.Time) error
	DeleteExpiredOrRevoked(ctx context.Context, expiredBefore time.Time, revokedBefore *time.Time) error
	Rotate(ctx context.Context, tokenID int64, next CreateRefreshTokenParams, now time.Time) (RefreshToken, error)
}

type RefreshTokenService struct {
	repo RefreshTokenRepository
}

func NewRefreshTokenService(repo RefreshTokenRepository) *RefreshTokenService {
	return &RefreshTokenService{repo: repo}
}
