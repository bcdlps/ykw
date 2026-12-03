package jwt

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	jwtlib "github.com/lestrrat-go/jwx/v4/jwt"
)

type Claims struct {
	jwtlib.Token

	JWTID       string
	Subject     string
	AppID       int64
	UserUUID    []byte
	SessionID   uuid.UUID
	Fingerprint string
}

func (c *Claims) ExpiresAt() time.Time {
	if c == nil || c.Token == nil {
		return time.Time{}
	}
	exp, _ := c.Token.Expiration()
	return exp
}

func (c *Claims) IssuedAt() time.Time {
	if c == nil || c.Token == nil {
		return time.Time{}
	}
	iat, _ := c.Token.IssuedAt()
	return iat
}

func ParseClaims(token jwtlib.Token) (*Claims, error) {
	if token == nil {
		return nil, fmt.Errorf("token is nil")
	}

	jti, _ := token.JwtID()

	sub, _ := token.Subject()
	uid, err := uuid.Parse(sub)
	if err != nil {
		return nil, fmt.Errorf("invalid subject claim format: %w", err)
	}

	appID, err := parseAppIDClaim(token)
	if err != nil {
		return nil, err
	}

	sidStr, err := jwtlib.Get[string](token, "sid")
	if err != nil {
		return nil, fmt.Errorf("failed to get sid claim: %w", err)
	}
	sid, err := uuid.Parse(sidStr)
	if err != nil {
		return nil, fmt.Errorf("invalid sid claim format: %w", err)
	}

	fp, _ := jwtlib.Get[string](token, "fp")

	return &Claims{
		Token:       token,
		JWTID:       jti,
		Subject:     sub,
		AppID:       appID,
		UserUUID:    uid[:],
		SessionID:   sid,
		Fingerprint: fp,
	}, nil
}

func parseAppIDClaim(token jwtlib.Token) (int64, error) {
	if v, err := jwtlib.Get[float64](token, "app_id"); err == nil {
		if v < 0 || v != float64(int64(v)) {
			return 0, fmt.Errorf("invalid app_id claim value: %v", v)
		}
		return int64(v), nil
	}
	if v, err := jwtlib.Get[int64](token, "app_id"); err == nil {
		if v < 0 {
			return 0, fmt.Errorf("invalid app_id claim value: %d", v)
		}
		return v, nil
	}
	if v, err := jwtlib.Get[int](token, "app_id"); err == nil {
		if v < 0 {
			return 0, fmt.Errorf("invalid app_id claim value: %d", v)
		}
		return int64(v), nil
	}
	return 0, fmt.Errorf("failed to get app_id claim")
}
