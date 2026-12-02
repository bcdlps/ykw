package jwt

import (
	"bcdlps/ykw/pkg/hashutil"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"errors"
	"fmt"
	"net"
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

type Manager struct {
	keys               KeyProvider
	issuer             string
	audience           string
	leeway             time.Duration
	accessTokenTTL     time.Duration
	fingerprintSecret  string
	enforceFingerprint bool
}

type Option func(*Manager)

func WithIssuer(issuer string) Option {
	return func(m *Manager) { m.issuer = issuer }
}

func WithAudience(aud string) Option {
	return func(m *Manager) { m.audience = aud }
}

func WithLeeway(d time.Duration) Option {
	return func(m *Manager) { m.leeway = d }
}

func WithAccessTokenTTL(d time.Duration) Option {
	return func(m *Manager) { m.accessTokenTTL = d }
}

func WithFingerprintSecret(secret string) Option {
	return func(m *Manager) { m.fingerprintSecret = secret }
}

func WithEnforceFingerprint(enforce bool) Option {
	return func(m *Manager) { m.enforceFingerprint = enforce }
}

func New(keys KeyProvider, opts ...Option) *Manager {
	m := &Manager{keys: keys}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *Manager) SignAccessToken(ctx context.Context, userUUID, sessionID uuid.UUID, appID int, ttl time.Duration, ip, userAgent string) (string, error) {
	effectiveTTL := ttl
	if effectiveTTL <= 0 {
		effectiveTTL = m.accessTokenTTL
	}
	if effectiveTTL <= 0 {
		return "", fmt.Errorf("access token ttl must be greater than 0")
	}
	return m.sign(ctx, userUUID, sessionID, appID, effectiveTTL, ip, userAgent)
}

func (m *Manager) sign(ctx context.Context, userUUID, sessionID uuid.UUID, appID int, ttl time.Duration, ip, userAgent string) (string, error) {
	if m.keys == nil {
		return "", fmt.Errorf("key provider is not configured")
	}

	kid, priv, err := m.keys.SigningKey(ctx, appID)
	if err != nil {
		return "", fmt.Errorf("failed to get signing key: %w", err)
	}

	fp := m.buildFingerprint(ip, userAgent)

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

	now := time.Now().UTC()
	builder := jwtlib.NewBuilder().
		JwtID(uuid.NewString()).
		Subject(userUUID.String()).
		IssuedAt(now).
		Expiration(now.Add(ttl)).
		Claim("app_id", appID).
		Claim("uid", userUUID.String()).
		Claim("sid", sessionID.String()).
		Claim("fp", fp)

	if m.issuer != "" {
		builder.Issuer(m.issuer)
	}
	if m.audience != "" {
		builder.Audience([]string{m.audience})
	}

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

func (m *Manager) Parse(ctx context.Context, tokenString string, currentIP, currentUserAgent string) (*Claims, error) {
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
	}

	if m.leeway > 0 {
		parseOpts = append(parseOpts, jwtlib.WithAcceptableSkew(m.leeway))
	}
	if m.issuer != "" {
		parseOpts = append(parseOpts, jwtlib.WithIssuer(m.issuer))
	}
	if m.audience != "" {
		parseOpts = append(parseOpts, jwtlib.WithAudience(m.audience))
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
		expectedFP := m.buildFingerprint(currentIP, currentUserAgent)
		if m.enforceFingerprint {
			if claims.Fingerprint == "" || claims.Fingerprint != expectedFP {
				return nil, fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expectedFP, claims.Fingerprint)
			}
		} else if claims.Fingerprint != "" && claims.Fingerprint != expectedFP {
			return nil, fmt.Errorf("%w: expected %s, got %s", ErrFingerprintMismatch, expectedFP, claims.Fingerprint)
		}
	}

	return claims, nil
}

func (m *Manager) buildFingerprint(ip, userAgent string) string {
	maskedIP := maskIPv4(ip)
	raw := maskedIP + "|" + userAgent

	if m.fingerprintSecret != "" {
		hexStr, err := hashutil.MAC256Hex([]byte(raw), []byte(m.fingerprintSecret))
		if err == nil && len(hexStr) >= 16 {
			return hexStr[:16]
		}
	}

	sum := hashutil.Sum256Hex([]byte(raw))
	if len(sum) >= 16 {
		return sum[:16]
	}
	return sum
}

func maskIPv4(ip string) string {
	if host, _, err := net.SplitHostPort(ip); err == nil {
		ip = host
	}

	parsed := net.ParseIP(ip)
	if parsed == nil {
		return ip
	}
	if v4 := parsed.To4(); v4 != nil {
		return fmt.Sprintf("%d.%d.%d.0", v4[0], v4[1], v4[2])
	}
	return parsed.String()
}
