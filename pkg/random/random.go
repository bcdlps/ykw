package random

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
)

const (
	AlphanumericCharset = "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789"
	UnambiguousCharset  = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"
	EasyInputCharset    = "abcdefghijkmnpqrstuvwxyABCDEFGHJKLMNPQRSTUVWXY3456789"
	EasyLowerCharset    = "abcdefghijkmnpqrstuvwxy3456789"
	NumericCharset      = "0123456789"
	SpecialCharset      = "!@#$%^&*-_+=?"

	maxRandomLength = 1 << 20
)

var (
	ErrInvalidLength   = errors.New("length must be between 1 and 1048576")
	ErrEmptyCharset    = errors.New("charset must not be empty")
	ErrNonASCIICharset = errors.New("charset must contain only ASCII characters")
)

func checkLength(length int) error {
	if length <= 0 || length > maxRandomLength {
		return fmt.Errorf("%w: got %d", ErrInvalidLength, length)
	}
	return nil
}

func Alphanumeric(length int) (string, error) {
	return FromCharset(length, AlphanumericCharset)
}

func Unambiguous(length int) (string, error) {
	return FromCharset(length, UnambiguousCharset)
}

func EasyInput(length int) (string, error) {
	return FromCharset(length, EasyInputCharset)
}

func EasyLower(length int) (string, error) {
	return FromCharset(length, EasyLowerCharset)
}

func Numeric(length int) (string, error) {
	return FromCharset(length, NumericCharset)
}

func Special(length int) (string, error) {
	return FromCharset(length, SpecialCharset)
}

func isUnreservedASCII(c byte) bool {
	return c <= 127
}

func FromCharset(length int, charset string) (string, error) {
	if err := checkLength(length); err != nil {
		return "", err
	}

	n := len(charset)
	if n == 0 {
		return "", ErrEmptyCharset
	}
	for i := range n {
		if !isUnreservedASCII(charset[i]) {
			return "", ErrNonASCIICharset
		}
	}

	if n == 1 {
		out := make([]byte, length)
		for i := range out {
			out[i] = charset[0]
		}
		return string(out), nil
	}

	bits := 0
	for m := n - 1; m > 0; m >>= 1 {
		bits++
	}
	mask := byte((1 << bits) - 1)

	result := make([]byte, length)
	readBuf := make([]byte, length)
	accepted := 0

	for accepted < length {
		if _, err := rand.Read(readBuf[accepted:]); err != nil {
			return "", fmt.Errorf("failed to read random bytes: %w", err)
		}
		for _, b := range readBuf[accepted:] {
			v := int(b & mask)
			if v < n {
				result[accepted] = charset[v]
				accepted++
				if accepted == length {
					break
				}
			}
		}
	}

	return string(result), nil
}

func Bytes(length int) ([]byte, error) {
	if err := checkLength(length); err != nil {
		return nil, err
	}
	buf := make([]byte, length)
	if _, err := rand.Read(buf); err != nil {
		return nil, fmt.Errorf("failed to read random bytes: %w", err)
	}
	return buf, nil
}

func Token(length int) (string, error) {
	b, err := Bytes(length)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func Hex(length int) (string, error) {
	b, err := Bytes(length)
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

func Must(fn func(int) (string, error), length int) string {
	s, err := fn(length)
	if err != nil {
		panic(fmt.Sprintf("failed to generate random string: %v", err))
	}
	return s
}

func MustAlphanumeric(length int) string {
	return Must(Alphanumeric, length)
}

func MustUnambiguous(length int) string {
	return Must(Unambiguous, length)
}

func MustEasyInput(length int) string {
	return Must(EasyInput, length)
}

func MustEasyLower(length int) string {
	return Must(EasyLower, length)
}

func MustNumeric(length int) string {
	return Must(Numeric, length)
}

func MustSpecial(length int) string {
	return Must(Special, length)
}

func MustToken(length int) string {
	return Must(Token, length)
}

func MustHex(length int) string {
	return Must(Hex, length)
}

func MustBytes(length int) []byte {
	b, err := Bytes(length)
	if err != nil {
		panic(fmt.Sprintf("failed to generate random bytes: %v", err))
	}
	return b
}
