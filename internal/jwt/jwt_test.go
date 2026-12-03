package jwt

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	jwtlib "github.com/lestrrat-go/jwx/v4/jwt"
)

const (
	testFingerprintSecret = "0123456789abcdef0123456789abcdef"
	testHMACSecretPrimary = "primary-hmac-secret-0123456789ab"
	testHMACSecretOld     = "previous-hmac-secret-0123456789a"
)

func mustGenerateRSAKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate rsa key failed: %v", err)
	}
	return key
}

func mustGenerateECDSAKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate ecdsa key failed: %v", err)
	}
	return key
}

func newTestManager(t *testing.T, priv *rsa.PrivateKey, enforceFP bool) (*Manager, int64, uuid.UUID) {
	t.Helper()
	appID := int64(1001)
	kid := uuid.New()
	provider := NewMemoryKeyProvider(appID, kid, priv)

	mgr := New(
		provider,
		WithIssuer("ykw-auth"),
		WithAudience("ykw-api"),
		WithLeeway(5*time.Second),
		WithAccessTokenTTL(15*time.Minute),
		WithFingerprintSecret(testFingerprintSecret),
		WithEnforceFingerprint(enforceFP),
	)
	return mgr, appID, kid
}

func newTestHMACManager(enforceFP bool) *HMACManager {
	return NewHMACManager(
		WithHMACSigningSecret(testHMACSecretPrimary),
		WithHMACVerifySecrets([]string{testHMACSecretOld}),
		WithHMACIssuer("ykw-auth"),
		WithHMACAudience("ykw-api"),
		WithHMACLeeway(5*time.Second),
		WithHMACAccessTokenTTL(15*time.Minute),
		WithHMACFingerprintSecret(testFingerprintSecret),
		WithHMACEnforceFingerprint(enforceFP),
	)
}

func TestPublicKeyToJWK(t *testing.T) {
	priv := mustGenerateRSAKey(t)

	jwkKey, err := PublicKeyToJWK("kid-1", &priv.PublicKey)
	if err != nil {
		t.Fatalf("PublicKeyToJWK failed: %v", err)
	}
	gotKID, ok := jwkKey.KeyID()
	if !ok || gotKID != "kid-1" {
		t.Fatalf("expected kid-1 (ok=true), got %q (ok=%v)", gotKID, ok)
	}
	if gotUse, ok := jwkKey.KeyUsage(); !ok || gotUse != "sig" {
		t.Fatalf("expected key usage sig, got %q (ok=%v)", gotUse, ok)
	}

	if _, err := PublicKeyToJWK("", &priv.PublicKey); err == nil {
		t.Fatal("expected error for empty kid")
	}
	if _, err := PublicKeyToJWK("kid-1", nil); err == nil {
		t.Fatal("expected error for nil public key")
	}
}

func TestSignAndParseAccessToken(t *testing.T) {
	ctx := context.Background()
	priv := mustGenerateRSAKey(t)
	mgr, appID, _ := newTestManager(t, priv, true)

	userUUID := uuid.New()
	sessionID := uuid.New()

	tokenStr, err := mgr.SignAccessToken(ctx, userUUID[:], sessionID, appID, 0, "192.168.1.25:54321", "Mozilla/5.0 Test")
	if err != nil {
		t.Fatalf("SignAccessToken failed: %v", err)
	}
	if tokenStr == "" {
		t.Fatal("expected non-empty token string")
	}

	claims, err := mgr.Parse(ctx, tokenStr, "192.168.1.99:41234", "Mozilla/5.0 Test")
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}
	if claims.AppID != appID {
		t.Fatalf("expected appID %d, got %d", appID, claims.AppID)
	}
	if !bytes.Equal(claims.UserUUID, userUUID[:]) {
		t.Fatalf("expected UserUUID %x, got %x", userUUID[:], claims.UserUUID)
	}
	if claims.SessionID != sessionID {
		t.Fatalf("expected SessionID %s, got %s", sessionID, claims.SessionID)
	}
	if claims.Subject != userUUID.String() {
		t.Fatalf("expected Subject %s, got %s", userUUID.String(), claims.Subject)
	}
	if claims.JWTID == "" {
		t.Fatal("expected non-empty JWTID")
	}
	if claims.ExpiresAt().Before(time.Now().UTC()) {
		t.Fatal("expected future expiration time")
	}
	if claims.IssuedAt().IsZero() {
		t.Fatal("expected non-zero issued at time")
	}
}

func TestSignWithECDSAKey(t *testing.T) {
	ctx := context.Background()
	ecPriv := mustGenerateECDSAKey(t)
	appID := int64(2002)
	kid := uuid.New()
	provider := NewMemoryKeyProvider(appID, kid, ecPriv)

	mgr := New(
		provider,
		WithIssuer("ykw-auth"),
		WithAudience("ykw-api"),
		WithAccessTokenTTL(10*time.Minute),
		WithFingerprintSecret(testFingerprintSecret),
	)

	userUUID := uuid.New()
	tokenStr, err := mgr.SignAccessToken(ctx, userUUID[:], uuid.New(), appID, 0, "10.0.0.5", "Go-http-client/1.1")
	if err != nil {
		t.Fatalf("SignAccessToken with ECDSA failed: %v", err)
	}

	claims, err := mgr.Parse(ctx, tokenStr, "10.0.0.8", "Go-http-client/1.1")
	if err != nil {
		t.Fatalf("Parse ECDSA token failed: %v", err)
	}
	if claims.AppID != appID {
		t.Fatalf("expected appID %d, got %d", appID, claims.AppID)
	}
	if claims.Subject != userUUID.String() {
		t.Fatalf("expected Subject %s, got %s", userUUID.String(), claims.Subject)
	}
}

func TestHMACSignAndParseWithRotation(t *testing.T) {
	ctx := context.Background()
	mgr := newTestHMACManager(true)

	userUUID := uuid.New()
	sessionID := uuid.New()
	appID := int64(0)

	tokenStr, err := mgr.SignAccessToken(ctx, userUUID[:], sessionID, appID, 0, "192.168.1.10:8080", "Agent/1.0")
	if err != nil {
		t.Fatalf("HMAC SignAccessToken failed: %v", err)
	}

	claims, err := mgr.Parse(ctx, tokenStr, "192.168.1.50:9090", "Agent/1.0")
	if err != nil {
		t.Fatalf("HMAC Parse failed: %v", err)
	}
	if claims.AppID != appID {
		t.Fatalf("expected appID %d, got %d", appID, claims.AppID)
	}
	if claims.Subject != userUUID.String() {
		t.Fatalf("expected Subject %s, got %s", userUUID.String(), claims.Subject)
	}
	if !bytes.Equal(claims.UserUUID, userUUID[:]) {
		t.Fatalf("expected UserUUID %x, got %x", userUUID[:], claims.UserUUID)
	}
	if claims.SessionID != sessionID {
		t.Fatalf("expected SessionID %s, got %s", sessionID, claims.SessionID)
	}

	// Token signed with previous secret should still verify during rotation window.
	oldSigner := NewHMACManager(
		WithHMACSigningSecret(testHMACSecretOld),
		WithHMACIssuer("ykw-auth"),
		WithHMACAudience("ykw-api"),
		WithHMACAccessTokenTTL(10*time.Minute),
		WithHMACFingerprintSecret(testFingerprintSecret),
		WithHMACEnforceFingerprint(true),
	)
	rotatedToken, err := oldSigner.SignAccessToken(ctx, userUUID[:], sessionID, appID, 0, "192.168.1.10", "Agent/1.0")
	if err != nil {
		t.Fatalf("oldSigner SignAccessToken failed: %v", err)
	}
	if _, err := mgr.Parse(ctx, rotatedToken, "192.168.1.12", "Agent/1.0"); err != nil {
		t.Fatalf("expected rotated token signed with previous secret to pass: %v", err)
	}

	// Mismatched fingerprint should fail.
	if _, err := mgr.Parse(ctx, tokenStr, "192.168.2.50", "Agent/1.0"); !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("expected ErrFingerprintMismatch on subnet change, got %v", err)
	}
}

func TestFingerprintValidation(t *testing.T) {
	ctx := context.Background()
	priv := mustGenerateRSAKey(t)
	mgr, appID, _ := newTestManager(t, priv, true)

	uid := uuid.New()
	tokenStr, err := mgr.SignAccessToken(ctx, uid[:], uuid.New(), appID, time.Minute, "192.168.10.2", "Browser/1.0")
	if err != nil {
		t.Fatalf("SignAccessToken failed: %v", err)
	}

	_, err = mgr.Parse(ctx, tokenStr, "192.168.20.2", "Browser/1.0")
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("expected ErrFingerprintMismatch on subnet change, got %v", err)
	}

	_, err = mgr.Parse(ctx, tokenStr, "192.168.10.2", "Browser/2.0")
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("expected ErrFingerprintMismatch on UA change, got %v", err)
	}
}

func TestEnforceFingerprintRejectsMissingClaim(t *testing.T) {
	ctx := context.Background()
	priv := mustGenerateRSAKey(t)
	mgr, _, kid := newTestManager(t, priv, true)

	now := time.Now().UTC()
	rawToken, err := jwtlib.NewBuilder().
		JwtID(uuid.NewString()).
		Subject(uuid.NewString()).
		Issuer("ykw-auth").
		Audience([]string{"ykw-api"}).
		IssuedAt(now).
		Expiration(now.Add(5*time.Minute)).
		Claim("app_id", 1001).
		Claim("sid", uuid.NewString()).
		Build()
	if err != nil {
		t.Fatalf("build raw token failed: %v", err)
	}

	signerKey, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		t.Fatalf("import signer key failed: %v", err)
	}
	if err := signerKey.Set(jwk.KeyIDKey, kid.String()); err != nil {
		t.Fatalf("set kid on signer key failed: %v", err)
	}

	signedBytes, err := jwtlib.Sign(rawToken, jwtlib.WithKey(jwa.RS256(), signerKey))
	if err != nil {
		t.Fatalf("sign raw token failed: %v", err)
	}

	_, err = mgr.Parse(ctx, string(signedBytes), "127.0.0.1", "curl/8.0")
	if !errors.Is(err, ErrFingerprintMismatch) {
		t.Fatalf("expected ErrFingerprintMismatch when fp missing and enforced, got %v", err)
	}
}

func TestParseErrors(t *testing.T) {
	ctx := context.Background()
	priv := mustGenerateRSAKey(t)
	mgr, appID, kid := newTestManager(t, priv, false)

	_, err := mgr.Parse(ctx, "not-a-jwt", "127.0.0.1", "ua")
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for malformed token, got %v", err)
	}

	now := time.Now().UTC()
	expToken, err := jwtlib.NewBuilder().
		JwtID(uuid.NewString()).
		Subject(uuid.NewString()).
		Issuer("ykw-auth").
		Audience([]string{"ykw-api"}).
		IssuedAt(now.Add(-2*time.Hour)).
		Expiration(now.Add(-1*time.Hour)).
		Claim("app_id", appID).
		Claim("sid", uuid.NewString()).
		Build()
	if err != nil {
		t.Fatalf("build expired token failed: %v", err)
	}

	signerKey, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		t.Fatalf("import signer key failed: %v", err)
	}
	if err := signerKey.Set(jwk.KeyIDKey, kid.String()); err != nil {
		t.Fatalf("set kid on signer key failed: %v", err)
	}

	expiredBytes, err := jwtlib.Sign(expToken, jwtlib.WithKey(jwa.RS256(), signerKey))
	if err != nil {
		t.Fatalf("sign expired token failed: %v", err)
	}

	_, err = mgr.Parse(ctx, string(expiredBytes), "127.0.0.1", "ua")
	if !errors.Is(err, ErrInvalidToken) {
		t.Fatalf("expected ErrInvalidToken for expired token, got %v", err)
	}

	uid := uuid.New()
	validToken, err := mgr.SignAccessToken(ctx, uid[:], uuid.New(), appID, time.Minute, "127.0.0.1", "ua")
	if err != nil {
		t.Fatalf("SignAccessToken failed: %v", err)
	}
	parts := strings.Split(validToken, ".")
	if len(parts) == 3 {
		parts[2] = parts[2] + "tamper"
		_, err = mgr.Parse(ctx, strings.Join(parts, "."), "127.0.0.1", "ua")
		if !errors.Is(err, ErrInvalidToken) {
			t.Fatalf("expected ErrInvalidToken for tampered signature, got %v", err)
		}
	}
}

func TestParseClaimsValidationErrors(t *testing.T) {
	if _, err := ParseClaims(nil); err == nil {
		t.Fatal("expected error for nil token")
	}

	badSubToken, err := jwtlib.NewBuilder().
		Subject("not-a-uuid").
		Claim("app_id", 1).
		Claim("sid", uuid.NewString()).
		Build()
	if err != nil {
		t.Fatalf("build token failed: %v", err)
	}
	if _, err := ParseClaims(badSubToken); err == nil {
		t.Fatal("expected error for invalid subject claim")
	}

	negAppIDToken, err := jwtlib.NewBuilder().
		Subject(uuid.NewString()).
		Claim("app_id", -1).
		Claim("sid", uuid.NewString()).
		Build()
	if err != nil {
		t.Fatalf("build token failed: %v", err)
	}
	if _, err := ParseClaims(negAppIDToken); err == nil {
		t.Fatal("expected error for negative app_id claim")
	}

	zeroAppIDToken, err := jwtlib.NewBuilder().
		Subject(uuid.NewString()).
		Claim("app_id", 0).
		Claim("sid", uuid.NewString()).
		Build()
	if err != nil {
		t.Fatalf("build token failed: %v", err)
	}
	claims, err := ParseClaims(zeroAppIDToken)
	if err != nil {
		t.Fatalf("expected zero app_id claim to be valid, got %v", err)
	}
	if claims.AppID != 0 {
		t.Fatalf("expected AppID 0, got %d", claims.AppID)
	}
}
