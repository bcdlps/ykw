package service

import (
	"context"
	"time"

	"github.com/google/uuid"
)

type HMACTokenSigner interface {
	SignAccessToken(ctx context.Context, userUUID []byte, sessionID uuid.UUID, appID int64, ttl time.Duration, ip, userAgent string) (string, error)
}

type AsymmetricTokenSigner interface {
	SignAccessToken(ctx context.Context, userUUID []byte, sessionID uuid.UUID, appID int64, ttl time.Duration, ip, userAgent string) (string, error)
}
