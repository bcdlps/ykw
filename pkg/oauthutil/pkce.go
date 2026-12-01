package oauthutil

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
)

const (
	codeVerifierBytes  = 32
	minCodeVerifierLen = 43
	maxCodeVerifierLen = 128
	defaultRandomBytes = 32
	maxRandomBytes     = 4096
)

var (
	ErrInvalidCodeVerifier = errors.New("invalid code_verifier: length must be 43-128 and contain only [A-Za-z0-9-._~]")
	ErrInvalidRandomLength = errors.New("invalid random byte length")
)

func isUnreserved(c byte) bool {
	switch {
	case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		return true
	default:
		return c == '-' || c == '.' || c == '_' || c == '~'
	}
}

func ValidateCodeVerifier(verifier string) error {
	if len(verifier) < minCodeVerifierLen || len(verifier) > maxCodeVerifierLen {
		return fmt.Errorf("%w: length is %d", ErrInvalidCodeVerifier, len(verifier))
	}
	for i := 0; i < len(verifier); i++ {
		if !isUnreserved(verifier[i]) {
			return fmt.Errorf("%w: invalid character %q", ErrInvalidCodeVerifier, verifier[i])
		}
	}
	return nil
}

func GenerateCodeVerifier() (string, error) {
	buf := make([]byte, codeVerifierBytes)
	if _, err := io.ReadFull(rand.Reader, buf); err != nil {
		return "", fmt.Errorf("failed to generate code_verifier: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

func GenerateRandomString(byteLen int) (string, error) {
	if byteLen == 0 {
		byteLen = defaultRandomBytes
	}
	if byteLen < 0 || byteLen > maxRandomBytes {
		return "", fmt.Errorf("%w: must be between 1 and %d", ErrInvalidRandomLength, maxRandomBytes)
	}

	b := make([]byte, byteLen)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", fmt.Errorf("failed to generate random string: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func ComputeS256CodeChallenge(codeVerifier string) string {
	sum := sha256.Sum256([]byte(codeVerifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

func VerifyPKCE(codeVerifier, codeChallenge, method string) bool {
	if codeVerifier == "" || codeChallenge == "" {
		return false
	}

	if method != "" && method != "S256" {
		return false
	}

	if err := ValidateCodeVerifier(codeVerifier); err != nil {
		return false
	}

	computed := ComputeS256CodeChallenge(codeVerifier)
	return subtle.ConstantTimeCompare([]byte(computed), []byte(codeChallenge)) == 1
}
