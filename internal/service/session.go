package service

import (
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/enum"
	"context"
	"database/sql"
	"errors"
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
	Tx(ctx context.Context, opts *sql.TxOptions, fn func(ctx context.Context, q *sqlc.Queries) error) error
	Create(ctx context.Context, params CreateSessionParams) (int64, error)
	Get(ctx context.Context, id int64) (Session, error)
	GetByIdentity(ctx context.Context, identity []byte) (Session, error)
	GetActiveByUserRealmApp(ctx context.Context, userID int64, realm enum.Realm, appID int64, now time.Time) (Session, error)
	ListByUserRealm(ctx context.Context, userID int64, realm enum.Realm, now time.Time) ([]Session, error)
	Touch(ctx context.Context, id int64, now time.Time) error
	RevokeByID(ctx context.Context, id int64, now time.Time) error
	RevokeByIdentity(ctx context.Context, identity []byte, now time.Time) error
	RevokeByUserRealmApp(ctx context.Context, userID int64, realm enum.Realm, appID int64, now time.Time) error
	RevokeByApp(ctx context.Context, appID int64, now time.Time) error
	RevokeAllByUser(ctx context.Context, userID int64, now time.Time) error
	DeleteExpiredOrRevoked(ctx context.Context, expiredBefore time.Time, revokedBefore *time.Time) error
}

type SessionService struct {
	repo SessionRepository
}

func NewSessionService(repo SessionRepository) *SessionService {
	return &SessionService{repo: repo}
}
