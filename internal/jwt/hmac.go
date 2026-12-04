package jwt

import (
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	jwtlib "github.com/lestrrat-go/jwx/v4/jwt"
)

type HMACSinger struct {
	signingSecret      []byte
	verifySecret       []byte
	issuer             string
	audience           string
	leeway             time.Duration
	accessTokenTTL     time.Duration
	fingerprintSecret  string
	enforceFingerprint bool
}

type HMACOption func(*HMACSinger)

func WithHMACSigningSecret(secret string) HMACOption {
	return func(m *HMACSinger) {
		m.signingSecret = []byte(secret)
	}
}

func WithHMACVerifySecrets(secret string) HMACOption {
	return func(m *HMACSinger) {
		m.verifySecret = []byte(secret)
	}
}

func WithHMACIssuer(issuer string) HMACOption {
	return func(m *HMACSinger) { m.issuer = issuer }
}

func WithHMACAudience(aud string) HMACOption {
	return func(m *HMACSinger) { m.audience = aud }
}

func WithHMACLeeway(d time.Duration) HMACOption {
	return func(m *HMACSinger) { m.leeway = d }
}

func WithHMACAccessTokenTTL(d time.Duration) HMACOption {
	return func(m *HMACSinger) { m.accessTokenTTL = d }
}

func WithHMACFingerprintSecret(secret string) HMACOption {
	return func(m *HMACSinger) { m.fingerprintSecret = secret }
}

func WithHMACEnforceFingerprint(enforce bool) HMACOption {
	return func(m *HMACSinger) { m.enforceFingerprint = enforce }
}

func NewHMACSinger(opts ...HMACOption) *HMACSinger {
	m := &HMACSinger{}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *HMACSinger) Sign(
	userUUID []byte,
	sessionIdentity uuid.UUID,
	appID int64,
	ip, userAgent string,
) (string, error) {
	uid, err := uuid.FromBytes(userUUID)
	if err != nil {
		return "", fmt.Errorf("invalid user uuid: %w", err)
	}

	jwkKey, err := jwk.Import[jwk.Key](m.signingSecret)
	if err != nil {
		return "", fmt.Errorf("failed to import hmac signing secret to JWK: %w", err)
	}

	fp := buildFingerprint(ip, userAgent, m.fingerprintSecret)
	uidStr := uid.String()
	now := time.Now().UTC()

	builder := jwtlib.NewBuilder().
		JwtID(uuid.NewString()).
		Subject(uidStr).
		IssuedAt(now).
		Expiration(now.Add(m.accessTokenTTL)).
		Claim("app_id", appID).
		Claim("sid", sessionIdentity.String()).
		Claim("fp", fp).
		Issuer(m.issuer).
		Audience([]string{m.audience})

	token, err := builder.Build()
	if err != nil {
		return "", fmt.Errorf("failed to build JWT token: %w", err)
	}

	signed, err := jwtlib.Sign(token, jwtlib.WithKey(jwa.HS256(), jwkKey))
	if err != nil {
		return "", fmt.Errorf("failed to sign JWT token: %w", err)
	}

	return string(signed), nil
}

func (m *HMACSinger) Parse(
	tokenString string,
	currentIP, currentUserAgent string,
) (*Claims, error) {
	jwkKey, err := jwk.Import[jwk.Key](m.signingSecret)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to import signing key: %v", ErrInvalidToken, err)
	}

	token, err := jwtlib.Parse(
		[]byte(tokenString),
		jwtlib.WithVerify(true),
		jwtlib.WithValidate(true),
		jwtlib.WithAcceptableSkew(m.leeway),
		jwtlib.WithIssuer(m.issuer),
		jwtlib.WithAudience(m.audience),
		jwtlib.WithKey(jwa.HS256(), jwkKey),
	)
	if err != nil {
		return nil, fmt.Errorf("%w: token verification or validation failed: %v", ErrInvalidToken, err)
	}

	claims, err := ParseClaims(token)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to parse claims: %v", ErrInvalidToken, err)
	}

	if m.fingerprintSecret != "" {
		expectedFP := buildFingerprint(currentIP, currentUserAgent, m.fingerprintSecret)
		if err := validateFingerprint(claims.Fingerprint, expectedFP, m.enforceFingerprint); err != nil {
			return nil, err
		}
	}

	return claims, nil
}
