package jwt

import (
	"crypto"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

type JWK = jwk.Key
type JWKSet = jwk.Set

func PublicKeyToJWK(kid string, pub crypto.PublicKey) (jwk.Key, error) {
	if kid == "" {
		return nil, fmt.Errorf("key id must not be empty")
	}
	if pub == nil {
		return nil, fmt.Errorf("public key must not be nil")
	}

	key, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		return nil, fmt.Errorf("failed to import public key to JWK: %w", err)
	}
	if err := key.Set(jwk.KeyIDKey, kid); err != nil {
		return nil, fmt.Errorf("failed to set key id on JWK: %w", err)
	}
	if err := key.Set(jwk.KeyUsageKey, "sig"); err != nil {
		return nil, fmt.Errorf("failed to set key usage on JWK: %w", err)
	}

	return key, nil
}
