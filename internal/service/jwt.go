package service

import (
	"context"

	"github.com/google/uuid"
)

type HMACJWTSinger interface {
	Sign(userUUID []byte, sessionIdentity uuid.UUID, appID int64, ip, userAgent string) (string, error)
}

type AsymmetricJWTSigner interface {
	Sign(ctx context.Context, userUUID []byte, sessionIdentity uuid.UUID, appID int64, ip, userAgent string) (string, error)
}
