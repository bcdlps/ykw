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
	AppID       int
	UserUUID    uuid.UUID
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

	appIDFloat, err := jwtlib.Get[float64](token, "app_id")
	if err != nil {
		return nil, fmt.Errorf("failed to get app_id claim: %w", err)
	}
	if appIDFloat <= 0 || appIDFloat != float64(int(appIDFloat)) {
		return nil, fmt.Errorf("invalid app_id claim value: %v", appIDFloat)
	}
	appID := int(appIDFloat)

	uidStr, err := jwtlib.Get[string](token, "uid")
	if err != nil {
		return nil, fmt.Errorf("failed to get uid claim: %w", err)
	}
	uid, err := uuid.Parse(uidStr)
	if err != nil {
		return nil, fmt.Errorf("invalid uid claim format: %w", err)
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
		UserUUID:    uid,
		SessionID:   sid,
		Fingerprint: fp,
	}, nil
}
