package jwt

import (
	"context"
	"fmt"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	jwtlib "github.com/lestrrat-go/jwx/v4/jwt"
)

type HMACManager struct {
	signingSecret      []byte
	verifySecrets      [][]byte
	issuer             string
	audience           string
	leeway             time.Duration
	accessTokenTTL     time.Duration
	fingerprintSecret  string
	enforceFingerprint bool
}

type HMACOption func(*HMACManager)

func WithHMACSigningSecret(secret string) HMACOption {
	return func(m *HMACManager) {
		if secret != "" {
			m.signingSecret = []byte(secret)
		}
	}
}

func WithHMACVerifySecrets(secrets []string) HMACOption {
	return func(m *HMACManager) {
		m.verifySecrets = make([][]byte, 0, len(secrets))
		for _, s := range secrets {
			if s != "" {
				m.verifySecrets = append(m.verifySecrets, []byte(s))
			}
		}
	}
}

func WithHMACIssuer(issuer string) HMACOption {
	return func(m *HMACManager) { m.issuer = issuer }
}

func WithHMACAudience(aud string) HMACOption {
	return func(m *HMACManager) { m.audience = aud }
}

func WithHMACLeeway(d time.Duration) HMACOption {
	return func(m *HMACManager) { m.leeway = d }
}

func WithHMACAccessTokenTTL(d time.Duration) HMACOption {
	return func(m *HMACManager) { m.accessTokenTTL = d }
}

func WithHMACFingerprintSecret(secret string) HMACOption {
	return func(m *HMACManager) { m.fingerprintSecret = secret }
}

func WithHMACEnforceFingerprint(enforce bool) HMACOption {
	return func(m *HMACManager) { m.enforceFingerprint = enforce }
}

func NewHMACManager(opts ...HMACOption) *HMACManager {
	m := &HMACManager{}
	for _, opt := range opts {
		if opt != nil {
			opt(m)
		}
	}
	return m
}

func (m *HMACManager) candidateSecrets() [][]byte {
	total := len(m.verifySecrets)
	if len(m.signingSecret) > 0 {
		total++
	}
	list := make([][]byte, 0, total)
	if len(m.signingSecret) > 0 {
		list = append(list, m.signingSecret)
	}
	for _, sec := range m.verifySecrets {
		if len(sec) > 0 {
			list = append(list, sec)
		}
	}
	return list
}

func (m *HMACManager) SignAccessToken(
	ctx context.Context,
	userUUID []byte,
	sessionID uuid.UUID,
	appID int64,
	ttl time.Duration,
	ip, userAgent string,
) (string, error) {
	_ = ctx

	if len(m.signingSecret) == 0 {
		return "", fmt.Errorf("hmac signing secret is not configured")
	}

	effectiveTTL := ttl
	if effectiveTTL <= 0 {
		effectiveTTL = m.accessTokenTTL
	}
	if effectiveTTL <= 0 {
		return "", fmt.Errorf("access token ttl must be greater than 0")
	}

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
		Expiration(now.Add(effectiveTTL)).
		Claim("app_id", appID).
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

	signed, err := jwtlib.Sign(token, jwtlib.WithKey(jwa.HS256(), jwkKey))
	if err != nil {
		return "", fmt.Errorf("failed to sign JWT token: %w", err)
	}

	return string(signed), nil
}

func (m *HMACManager) Parse(
	ctx context.Context,
	tokenString string,
	currentIP, currentUserAgent string,
) (*Claims, error) {
	_ = ctx

	candidates := m.candidateSecrets()
	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: no hmac secret configured", ErrInvalidToken)
	}

	baseOpts := []jwtlib.ParseOption{
		jwtlib.WithVerify(true),
		jwtlib.WithValidate(true),
	}
	if m.leeway > 0 {
		baseOpts = append(baseOpts, jwtlib.WithAcceptableSkew(m.leeway))
	}
	if m.issuer != "" {
		baseOpts = append(baseOpts, jwtlib.WithIssuer(m.issuer))
	}
	if m.audience != "" {
		baseOpts = append(baseOpts, jwtlib.WithAudience(m.audience))
	}

	var (
		token     jwtlib.Token
		verifyErr error
	)
	for _, sec := range candidates {
		jwkKey, err := jwk.Import[jwk.Key](sec)
		if err != nil {
			verifyErr = err
			continue
		}
		opts := append(append([]jwtlib.ParseOption(nil), baseOpts...), jwtlib.WithKey(jwa.HS256(), jwkKey))
		parsed, err := jwtlib.Parse([]byte(tokenString), opts...)
		if err == nil {
			token = parsed
			verifyErr = nil
			break
		}
		verifyErr = err
	}
	if token == nil {
		return nil, fmt.Errorf("%w: token verification or validation failed: %w", ErrInvalidToken, verifyErr)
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
