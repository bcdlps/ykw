package service

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/db"
	sqlc "bcdlps/ykw/internal/db/sqlc/mysql"
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/internal/password"
	"bcdlps/ykw/pkg/hashutil"
	"bcdlps/ykw/pkg/random"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/google/uuid"
)

var (
	ErrUserNotFound       = errors.New("user not found")
	ErrUserDisabled       = errors.New("user disabled")
	ErrUserAlreadyExists  = errors.New("user already exists")
	ErrInvalidCredentials = errors.New("invalid credentials")
)

type User struct {
	ID           int64
	UUID         []byte
	Username     string
	Email        string
	PasswordHash []byte
	Status       bool
	IsAdmin      bool
	LastLoginAt  *time.Time
	CreatedAt    time.Time
	UpdatedAt    time.Time
	DeletedAt    *time.Time
}

type CreateUserParams struct {
	UUID         []byte
	Username     string
	Email        string
	PasswordHash []byte
	Status       bool
	IsAdmin      bool
	Now          time.Time
}

type UserRepository interface {
	Tx(ctx context.Context, opts *sql.TxOptions, fn func(ctx context.Context, q *sqlc.Queries) error) error
	Create(ctx context.Context, params CreateUserParams) error
	Get(ctx context.Context, id int64) (User, error)
	GetByName(ctx context.Context, username string) (User, error)
	GetByEmail(ctx context.Context, email string) (User, error)
	GetByUUID(ctx context.Context, id []byte) (User, error)
	CheckDuplicate(ctx context.Context, username, email string, excludeID int64) (bool, error)
	List(ctx context.Context, limit, offset int32) ([]User, error)
	Count(ctx context.Context) (int64, error)
	UpdateLastLogin(ctx context.Context, id int64, at time.Time) error
	UpdatePassword(ctx context.Context, id int64, passwordHash []byte, now time.Time) error
	UpdateStatus(ctx context.Context, id int64, status bool, now time.Time) error
	SoftDelete(ctx context.Context, id int64, now time.Time) error
	DisableAndRevokeAll(ctx context.Context, id int64, now time.Time) error
	SoftDeleteAndRevokeAll(ctx context.Context, id int64, now time.Time) error
}

type UserService struct {
	repo             UserRepository
	sessionRepo      SessionRepository
	refreshTokenRepo RefreshTokenRepository
	txManager        *db.TxManager
	tokenSigner      HMACTokenSigner
}

func NewUserService(
	repo UserRepository,
	sessionRepo SessionRepository,
	refreshTokenRepo RefreshTokenRepository,
	txManager *db.TxManager,
	tokenSigner HMACTokenSigner,
) *UserService {
	return &UserService{
		repo:             repo,
		sessionRepo:      sessionRepo,
		refreshTokenRepo: refreshTokenRepo,
		txManager:        txManager,
		tokenSigner:      tokenSigner,
	}
}

type LoginResult struct {
	AccessToken  string
	RefreshToken string
}

func (s *UserService) Login(ctx context.Context, username, passwordStr string, appID int64, ip, userAgent string) (LoginResult, error) {
	user, err := s.repo.GetByName(ctx, username)
	if err != nil {
		if errors.Is(err, ErrUserNotFound) {
			return LoginResult{}, ErrInvalidCredentials
		}
		slog.Error("[User Login] GetByName failed", "username", username, "err", err)
		return LoginResult{}, ErrInvalidCredentials
	}

	if !user.Status {
		return LoginResult{}, ErrUserDisabled
	}

	ok, err := password.Validate(passwordStr, string(user.PasswordHash))
	if err != nil {
		slog.Error("[User Login] Validate password failed", "user_id", user.ID, "err", err)
		return LoginResult{}, ErrInvalidCredentials
	}

	if !ok {
		return LoginResult{}, ErrInvalidCredentials
	}

	if s.tokenSigner == nil {
		slog.Error("[User Login] token signer is not configured", "user_id", user.ID)
		return LoginResult{}, fmt.Errorf("token signer is not configured")
	}

	plainRefreshToken, err := random.Alphanumeric(64)
	if err != nil {
		return LoginResult{}, fmt.Errorf("generate refresh token: %w", err)
	}
	refreshIdentity := hashutil.Sum256([]byte(plainRefreshToken))

	var realm enum.Realm
	if user.IsAdmin {
		realm = enum.RealmAdmin
	} else {
		realm = enum.RealmApp
	}

	now := time.Now()
	jwtCfg := conf.Get().JWT
	refreshExpiresAt := now.Add(jwtCfg.RefreshTokenTTL)
	sessionIdentity := uuid.New()
	refreshJTI := uuid.New()

	var sessionID int64
	err = s.sessionRepo.Tx(ctx, nil, func(txCtx context.Context, q *sqlc.Queries) error {
		createdSessionID, err := q.SessionCreate(txCtx, sqlc.SessionCreateParams{
			Realm:        realm,
			AppID:        appID,
			UserID:       user.ID,
			Identity:     sessionIdentity[:],
			AuthMethod:   enum.SessionAuthMethodPassword,
			Ip:           ip,
			UserAgent:    userAgent,
			LastActiveAt: &now,
			ExpiresAt:    refreshExpiresAt,
			CreatedAt:    now,
			UpdatedAt:    now,
		})
		if err != nil {
			return fmt.Errorf("create session: %w", err)
		}

		if err := q.RefreshTokenCreate(txCtx, sqlc.RefreshTokenCreateParams{
			Realm:     realm,
			AppID:     int64(appID),
			UserID:    user.ID,
			SessionID: createdSessionID,
			Jti:       refreshJTI[:],
			Identity:  refreshIdentity,
			ExpiresAt: refreshExpiresAt,
			CreatedAt: now,
		}); err != nil {
			return fmt.Errorf("create refresh token: %w", err)
		}

		sessionID = createdSessionID
		return nil
	})
	if err != nil {
		slog.Error("[User Login] create session and refresh token failed", "user_id", user.ID, "err", err)
		return LoginResult{}, err
	}

	accessToken, err := s.tokenSigner.SignAccessToken(ctx, user.UUID, sessionIdentity, appID, jwtCfg.AccessTokenTTL, ip, userAgent)
	if err != nil {
		slog.Error("[User Login] sign access token failed", "user_id", user.ID, "session_id", sessionID, "err", err)
		return LoginResult{}, fmt.Errorf("sign access token: %w", err)
	}

	return LoginResult{
		AccessToken:  accessToken,
		RefreshToken: plainRefreshToken,
	}, nil
}
