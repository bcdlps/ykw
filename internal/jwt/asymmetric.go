package jwt

import (
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	jwtlib "github.com/lestrrat-go/jwx/v4/jwt"
)

var (
	ErrInvalidToken        = errors.New("invalid token")
	ErrFingerprintMismatch = errors.New("client fingerprint mismatch")
)

type AsymmetricSinger struct {
	keys               KeyProvider
	issuer             string
	audience           string
	leeway             time.Duration
	accessTokenTTL     time.Duration
	fingerprintSecret  string
	enforceFingerprint bool
}

type Option func(*AsymmetricSinger)

func WithIssuer(issuer string) Option {
	return func(m *AsymmetricSinger) { m.issuer = issuer }
}

func WithAudience(aud string) Option {
	return func(m *AsymmetricSinger) { m.audience = aud }
}

func WithLeeway(d time.Duration) Option {
	return func(m *AsymmetricSinger) { m.leeway = d }
}

func WithAccessTokenTTL(d time.Duration) Option {
	return func(m *AsymmetricSinger) { m.accessTokenTTL = d }
}

func WithFingerprintSecret(secret string) Option {
	return func(m *AsymmetricSinger) { m.fingerprintSecret = secret }
}

func WithEnforceFingerprint(enforce bool) Option {
	return func(m *AsymmetricSinger) { m.enforceFingerprint = enforce }
}

func NewAsymmetricSinger(keys KeyProvider, opts ...Option) *AsymmetricSinger {
	m := &AsymmetricSinger{keys: keys}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *AsymmetricSinger) Sign(ctx context.Context, userUUID []byte, sessionIdentity uuid.UUID, appID int64, ip, userAgent string) (string, error) {
	return m.sign(ctx, userUUID, sessionIdentity, appID, m.accessTokenTTL, ip, userAgent)
}

func (m *AsymmetricSinger) sign(ctx context.Context, userUUID []byte, sessionIdentity uuid.UUID, appID int64, ttl time.Duration, ip, userAgent string) (string, error) {
	if m.keys == nil {
		return "", fmt.Errorf("key provider is not configured")
	}

	uid, err := uuid.FromBytes(userUUID)
	if err != nil {
		return "", fmt.Errorf("invalid user uuid: %w", err)
	}

	kid, priv, err := m.keys.SigningKey(ctx, appID)
	if err != nil {
		return "", fmt.Errorf("failed to get signing key: %w", err)
	}

	fp := buildFingerprint(ip, userAgent, m.fingerprintSecret)

	var alg jwa.SignatureAlgorithm
	switch priv.(type) {
	case *rsa.PrivateKey:
		alg = jwa.RS256()
	case *ecdsa.PrivateKey:
		alg = jwa.ES256()
	default:
		return "", fmt.Errorf("unsupported private key type: %T", priv)
	}

	jwkKey, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		return "", fmt.Errorf("failed to convert private key to JWK: %w", err)
	}
	if err := jwkKey.Set(jwk.KeyIDKey, kid.String()); err != nil {
		return "", fmt.Errorf("failed to set key id on JWK: %w", err)
	}

	uidStr := uid.String()
	now := time.Now().UTC()
	builder := jwtlib.NewBuilder().
		JwtID(uuid.NewString()).
		Subject(uidStr).
		IssuedAt(now).
		Expiration(now.Add(ttl)).
		Claim("app_id", appID).
		Claim("sid", sessionIdentity.String()).
		Claim("fp", fp).
		Issuer(m.issuer).
		Audience([]string{m.audience})

	token, err := builder.Build()
	if err != nil {
		return "", fmt.Errorf("failed to build JWT token: %w", err)
	}

	signed, err := jwtlib.Sign(token, jwtlib.WithKey(alg, jwkKey))
	if err != nil {
		return "", fmt.Errorf("failed to sign JWT token: %w", err)
	}

	return string(signed), nil
}

func (m *AsymmetricSinger) Parse(ctx context.Context, tokenString string, currentIP, currentUserAgent string) (*Claims, error) {
	if m.keys == nil {
		return nil, fmt.Errorf("key provider is not configured")
	}

	msg, err := jws.Parse([]byte(tokenString))
	if err != nil {
		return nil, fmt.Errorf("%w: failed to parse JWS structure: %w", ErrInvalidToken, err)
	}

	if len(msg.Signatures()) == 0 {
		return nil, fmt.Errorf("%w: missing JWS signature", ErrInvalidToken)
	}

	headers := msg.Signatures()[0].ProtectedHeaders()
	kidStr, _ := headers.KeyID()
	alg, _ := headers.Algorithm()

	kid, err := uuid.Parse(kidStr)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid key id format: %w", ErrInvalidToken, err)
	}

	pub, err := m.keys.VerifyKey(ctx, kid)
	if err != nil {
		return nil, fmt.Errorf("failed to get verification key: %w", err)
	}

	parseOpts := []jwtlib.ParseOption{
		jwtlib.WithVerify(true),
		jwtlib.WithKey(alg, pub),
		jwtlib.WithValidate(true),
		jwtlib.WithAcceptableSkew(m.leeway),
		jwtlib.WithIssuer(m.issuer),
		jwtlib.WithAudience(m.audience),
	}

	token, err := jwtlib.Parse([]byte(tokenString), parseOpts...)
	if err != nil {
		return nil, fmt.Errorf("%w: token verification or validation failed: %w", ErrInvalidToken, err)
	}

	claims, err := ParseClaims(token)
	if err != nil {
		return nil, fmt.Errorf("%w: failed to parse claims: %w", ErrInvalidToken, err)
	}

	if m.fingerprintSecret != "" {
		expectedFP := buildFingerprint(currentIP, currentUserAgent, m.fingerprintSecret)
		if err := validateFingerprint(claims.Fingerprint, expectedFP, m.enforceFingerprint); err != nil {
			return nil, err
		}
	}

	return claims, nil
}
