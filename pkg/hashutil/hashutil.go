package hashutil

import (
	"crypto/hmac"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"

	"golang.org/x/crypto/blake2b"
)

const (
	MinMACKeySize = 32
	MaxMACKeySize = 64
)

var (
	ErrMACKeyTooShort = errors.New("mac key is too short")
	ErrMACKeyTooLong  = errors.New("mac key is too long")
)

func Sum256(data []byte) []byte {
	sum := blake2b.Sum256(data)
	return sum[:]
}

func Sum256Hex(data []byte) string {
	return hex.EncodeToString(Sum256(data))
}

func sumReader(h hash.Hash, r io.Reader) ([]byte, error) {
	if _, err := io.Copy(h, r); err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func Sum256Reader(r io.Reader) ([]byte, error) {
	h, err := blake2b.New256(nil)
	if err != nil {
		return nil, err
	}
	return sumReader(h, r)
}

func Sum256ReaderHex(r io.Reader) (string, error) {
	sum, err := Sum256Reader(r)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

func HashToken(token string) string {
	return Sum256Hex([]byte(token))
}

func VerifyToken(token, storedHashHex string) bool {
	stored, err := hex.DecodeString(storedHashHex)
	if err != nil {
		return false
	}
	actual := Sum256([]byte(token))
	return hmac.Equal(actual, stored)
}

func checkMACKey(key []byte) error {
	if len(key) < MinMACKeySize {
		return fmt.Errorf("%w: minimum %d bytes, got %d", ErrMACKeyTooShort, MinMACKeySize, len(key))
	}
	if len(key) > MaxMACKeySize {
		return fmt.Errorf("%w: maximum %d bytes, got %d", ErrMACKeyTooLong, MaxMACKeySize, len(key))
	}
	return nil
}

func newMAC(key []byte) (hash.Hash, error) {
	if err := checkMACKey(key); err != nil {
		return nil, err
	}
	return blake2b.New256(key)
}

func MAC256(data, key []byte) ([]byte, error) {
	h, err := newMAC(key)
	if err != nil {
		return nil, err
	}
	_, _ = h.Write(data)
	return h.Sum(nil), nil
}

func MAC256Hex(data, key []byte) (string, error) {
	sum, err := MAC256(data, key)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

func MAC256Base64(data, key []byte) (string, error) {
	sum, err := MAC256(data, key)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

func MAC256Reader(r io.Reader, key []byte) ([]byte, error) {
	h, err := newMAC(key)
	if err != nil {
		return nil, err
	}
	return sumReader(h, r)
}

func MAC256ReaderHex(r io.Reader, key []byte) (string, error) {
	sum, err := MAC256Reader(r, key)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(sum), nil
}

func MAC256ReaderBase64(r io.Reader, key []byte) (string, error) {
	sum, err := MAC256Reader(r, key)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(sum), nil
}

func VerifyMAC256Hex(data, key []byte, expectedHex string) bool {
	expected, err := hex.DecodeString(expectedHex)
	if err != nil {
		return false
	}
	actual, err := MAC256(data, key)
	if err != nil {
		return false
	}
	return hmac.Equal(actual, expected)
}

func VerifyMAC256Base64(data, key []byte, expectedBase64 string) bool {
	expected, err := base64.RawURLEncoding.DecodeString(expectedBase64)
	if err != nil {
		return false
	}
	actual, err := MAC256(data, key)
	if err != nil {
		return false
	}
	return hmac.Equal(actual, expected)
}

func ConstantTimeEqual(a, b []byte) bool {
	return subtle.ConstantTimeCompare(a, b) == 1
}
