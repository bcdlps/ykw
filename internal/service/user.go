package service

import (
	"context"
	"errors"
	"time"
)

var (
	ErrUserNotFound      = errors.New("user not found")
	ErrUserDuplicate     = errors.New("user already exists")
	ErrUserDisabled      = errors.New("user disabled")
	ErrInvalidCreds      = errors.New("invalid credentials")
	ErrUserAlreadyExists = errors.New("user already exists")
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
	repo UserRepository
}

func NewUserService(repo UserRepository) *UserService {
	return &UserService{repo: repo}
}
