package jwt

import (
	"context"
	"crypto"
	"errors"
	"fmt"

	"github.com/google/uuid"
)

var ErrKeyNotFound = errors.New("key not found")

type KeyProvider interface {
	SigningKey(ctx context.Context, appID int64) (kid uuid.UUID, priv crypto.Signer, err error)
	VerifyKey(ctx context.Context, kid uuid.UUID) (pub crypto.PublicKey, err error)
}

type MemoryKeyProvider struct {
	appID int64
	kid   uuid.UUID
	priv  crypto.Signer
}

func NewMemoryKeyProvider(appID int64, kid uuid.UUID, priv crypto.Signer) *MemoryKeyProvider {
	return &MemoryKeyProvider{appID: appID, kid: kid, priv: priv}
}

func (p *MemoryKeyProvider) SigningKey(_ context.Context, appID int64) (uuid.UUID, crypto.Signer, error) {
	if appID != p.appID {
		return uuid.Nil, nil, fmt.Errorf("%w: signing key for app_id %d", ErrKeyNotFound, appID)
	}
	return p.kid, p.priv, nil
}

func (p *MemoryKeyProvider) VerifyKey(_ context.Context, kid uuid.UUID) (crypto.PublicKey, error) {
	if kid != p.kid {
		return nil, fmt.Errorf("%w: verification key for kid %s", ErrKeyNotFound, kid)
	}
	return p.priv.Public(), nil
}
