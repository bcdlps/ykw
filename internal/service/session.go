package service

import (
	"bcdlps/ykw/internal/cache/redis"
	"bcdlps/ykw/internal/consts"
	"bcdlps/ykw/internal/enum"
	"context"
	"encoding/hex"
	"errors"
	"log/slog"
	"time"
)

var (
	ErrSessionNotFound = errors.New("session not found")
	ErrSessionRevoked  = errors.New("session revoked")
	ErrSessionExpired  = errors.New("session expired")
)

type Session struct {
	ID           int64
	Realm        enum.Realm
	AppID        int64
	UserID       int64
	Identity     []byte
	AuthMethod   enum.SessionAuthMethod
	IP           string
	UserAgent    string
	LastActiveAt *time.Time
	ExpiresAt    time.Time
	RevokedAt    *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
}

type CreateSessionParams struct {
	Realm        enum.Realm
	AppID        int64
	UserID       int64
	Identity     []byte
	AuthMethod   enum.SessionAuthMethod
	IP           string
	UserAgent    string
	LastActiveAt *time.Time
	ExpiresAt    time.Time
	Now          time.Time
}

type SessionRepository interface {
	WithinTx(ctx context.Context, opts *TxOptions, fn func(ctx context.Context, txRepo SessionRepository) error) error
	Create(ctx context.Context, params CreateSessionParams) (int64, error)
	Get(ctx context.Context, id int64) (Session, error)
	GetByIdentity(ctx context.Context, identity []byte) (Session, error)
	GetActiveByUserRealmApp(ctx context.Context, userID int64, realm enum.Realm, appID int64, now time.Time) (Session, error)
	ListByUserRealm(ctx context.Context, userID int64, realm enum.Realm, now time.Time) ([]Session, error)
	Touch(ctx context.Context, identify []byte, now time.Time) error
	RevokeByID(ctx context.Context, id int64, now time.Time) error
	RevokeByIdentity(ctx context.Context, identity []byte, now time.Time) error
	RevokeByUserRealmApp(ctx context.Context, userID int64, realm enum.Realm, appID int64, now time.Time) error
	RevokeByApp(ctx context.Context, appID int64, now time.Time) error
	RevokeAllByUser(ctx context.Context, userID int64, now time.Time) error
	DeleteExpiredOrRevoked(ctx context.Context, expiredBefore time.Time, revokedBefore *time.Time) error
}

type SessionService struct {
	repo SessionRepository
	rds  *redis.Redis
}

func NewSessionService(repo SessionRepository) *SessionService {
	return &SessionService{repo: repo, rds: redis.DB()}
}

func (s *SessionService) Touch(ctx context.Context, identity []byte) {
	identityStr := hex.EncodeToString(identity)
	cacheKey := consts.RedisSessionTouchPrefix + identityStr
	success, err := s.rds.SetNX(ctx, cacheKey, "1", 5*time.Minute)
	if err != nil {
		slog.Error("[Session Touch] set touch key failed", "err", err)
		return
	}

	if !success {
		return
	}

	t := time.Now()

	identityBytes := make([]byte, len(identity))
	copy(identityBytes, identity)

	go func() {
		bgCtx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()

		if err := s.repo.Touch(bgCtx, identityBytes, t); err != nil {
			slog.Error("[Session Touch] touch failed", "err", err)

			if err := s.rds.Del(bgCtx, cacheKey); err != nil {
				slog.Error("[Session Touch] delete touch key failed", "err", err)
			}
		}
	}()
}
