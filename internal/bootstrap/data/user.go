package data

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"bcdlps/ykw/internal/db"
	"bcdlps/ykw/internal/password"
	"bcdlps/ykw/internal/repository/mysql"
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/pkg/random"

	"github.com/google/uuid"
)

const initAdminTimeout = 10 * time.Second

type InitUserAdminResult struct {
	Created       bool
	AlreadyExists bool
	ExistingCount int64
	UUID          string
	Username      string
	RawPassword   string
	Email         string
}

type adminUserStore interface {
	Count(ctx context.Context) (int64, error)
	Create(ctx context.Context, params service.CreateUserParams) error
}

func initUserAdmin(tx *db.TxManager, opts InitOptions) error {
	userRepo, err := mysql.NewUserRepository(tx)
	if err != nil {
		return fmt.Errorf("init user repository: %w", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), initAdminTimeout)
	defer cancel()

	res, err := initUserAdminWithStore(ctx, userRepo, opts)
	if err != nil {
		return err
	}

	printAdminInitResult(res)
	return nil
}

func initUserAdminWithStore(ctx context.Context, store adminUserStore, opts InitOptions) (InitUserAdminResult, error) {
	username := strings.TrimSpace(opts.AdminUsername)
	email := strings.TrimSpace(opts.AdminEmail)

	if username == "" {
		return InitUserAdminResult{}, errors.New("admin username is required")
	}
	if email == "" {
		return InitUserAdminResult{}, errors.New("admin email is required")
	}

	count, err := store.Count(ctx)
	if err != nil {
		return InitUserAdminResult{}, fmt.Errorf("count users: %w", err)
	}
	if count > 0 {
		slog.Info("skip initializing admin user", "existing_count", count)
		return InitUserAdminResult{
			AlreadyExists: true,
			ExistingCount: count,
		}, nil
	}

	rawPassword := random.MustEasyInput(12)
	passwordHash, err := password.Hash(rawPassword)
	if err != nil {
		return InitUserAdminResult{}, fmt.Errorf("hash admin password: %w", err)
	}

	adminID := uuid.New()

	err = store.Create(ctx, service.CreateUserParams{
		UUID:         adminID[:],
		Username:     username,
		PasswordHash: []byte(passwordHash),
		Email:        email,
		Status:       true,
		IsAdmin:      true,
		Now:          time.Now(),
	})
	if err != nil {
		if errors.Is(err, service.ErrUserAlreadyExists) {
			slog.Info("admin user already initialized concurrently")
			return InitUserAdminResult{
				AlreadyExists: true,
				ExistingCount: count,
			}, nil
		}
		return InitUserAdminResult{}, fmt.Errorf("create admin user: %w", err)
	}

	slog.Info("initialized default admin user", "uuid", adminID.String(), "username", username)
	return InitUserAdminResult{
		Created:     true,
		UUID:        adminID.String(),
		Username:    username,
		RawPassword: rawPassword,
		Email:       email,
	}, nil
}

func printAdminInitResult(res InitUserAdminResult) {
	if res.AlreadyExists {
		fmt.Printf("[skip] admin user already exists (count=%d)\n", res.ExistingCount)
		return
	}
	if res.Created {
		fmt.Printf("[ok] default admin created\n  uuid     : %s\n  username : %s\n  email    : %s\n  password : %s\n",
			res.UUID, res.Username, res.Email, res.RawPassword,
		)
	}
}
