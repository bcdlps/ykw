package password

import (
	"bcdlps/ykw/internal/conf"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/argon2"
)

const (
	defaultVariant = "argon2id"
	defaultVersion = argon2.Version

	maxPasswordLength = 1024

	maxDecodedMemory  = 1 << 20 // 1 GiB
	maxDecodedTime    = 100
	maxDecodedThreads = 64

	minKeyLength = 16
	maxKeyLength = 128
	minSaltLen   = 8
	maxSaltLen   = 64
)

var (
	ErrEmptyPassword    = errors.New("password can't be empty")
	ErrPasswordTooLong  = errors.New("password is too long")
	ErrBusy             = errors.New("server is busy, try again later")
	ErrInvalidHash      = errors.New("invalid password hash")
	ErrParamsOutOfRange = errors.New("crypto params are out of range")
)

type hasher struct {
	semaphore chan struct{}
}

func newHasher() *hasher {
	cfg := conf.Get().Password
	return &hasher{
		semaphore: make(chan struct{}, cfg.MaxConcurrency),
	}
}

var current atomic.Pointer[hasher]

func Init() {
	current.Store(newHasher())
}

func getHasher() *hasher {
	if h := current.Load(); h != nil {
		return h
	}
	h := newHasher()
	if current.CompareAndSwap(nil, h) {
		return h
	}
	return current.Load()
}

func Hash(password string) (string, error) {
	return HashWithContext(context.Background(), password)
}

func HashWithContext(ctx context.Context, password string) (string, error) {
	return getHasher().hashWithContext(ctx, password)
}

func Validate(password, encodedHash string) (bool, error) {
	return ValidateWithContext(context.Background(), password, encodedHash)
}

func ValidateWithContext(ctx context.Context, password, encodedHash string) (bool, error) {
	return getHasher().validateWithContext(ctx, password, encodedHash)
}

func NeedsRehash(encodedHash string) bool {
	return getHasher().needsRehash(encodedHash)
}

func (h *hasher) hashWithContext(ctx context.Context, password string) (string, error) {
	if password == "" {
		return "", ErrEmptyPassword
	}
	if len(password) > maxPasswordLength {
		return "", ErrPasswordTooLong
	}

	cfg := conf.Get().Password
	if err := h.acquire(ctx, cfg.WaitTimeout); err != nil {
		return "", err
	}
	defer h.release()

	salt := make([]byte, cfg.SaltLen)
	if _, err := io.ReadFull(rand.Reader, salt); err != nil {
		return "", fmt.Errorf("generate salt: %w", err)
	}

	hash := argon2.IDKey(
		[]byte(password),
		salt,
		cfg.Time,
		cfg.Memory,
		cfg.Threads,
		cfg.KeyLength,
	)

	b64Salt := base64.RawStdEncoding.EncodeToString(salt)
	b64Hash := base64.RawStdEncoding.EncodeToString(hash)

	return fmt.Sprintf("$%s$v=%d$m=%d,t=%d,p=%d$%s$%s",
		defaultVariant, defaultVersion, cfg.Memory, cfg.Time, cfg.Threads, b64Salt, b64Hash), nil
}

func (h *hasher) validateWithContext(ctx context.Context, password, encodedHash string) (bool, error) {
	if password == "" {
		return false, ErrEmptyPassword
	}
	if encodedHash == "" {
		return false, fmt.Errorf("%w: encoded hash is empty", ErrInvalidHash)
	}
	if len(password) > maxPasswordLength {
		return false, ErrPasswordTooLong
	}

	params, err := parseEncodedHash(encodedHash)
	if err != nil {
		return false, err
	}

	cfg := conf.Get().Password
	if err := h.acquire(ctx, cfg.WaitTimeout); err != nil {
		return false, err
	}
	defer h.release()

	expectHash := argon2.IDKey(
		[]byte(password), params.salt, params.time, params.memory, params.threads, uint32(len(params.hash)),
	)
	return subtle.ConstantTimeCompare(expectHash, params.hash) == 1, nil
}

func (h *hasher) needsRehash(encodedHash string) bool {
	params, err := parseEncodedHash(encodedHash)
	if err != nil {
		return true
	}

	cfg := conf.Get().Password
	return params.memory != cfg.Memory ||
		params.time != cfg.Time ||
		params.threads != cfg.Threads ||
		uint32(len(params.hash)) != cfg.KeyLength
}

type hashParams struct {
	memory  uint32
	time    uint32
	threads uint8
	salt    []byte
	hash    []byte
}

func parseEncodedHash(encodedHash string) (*hashParams, error) {
	p := strings.Split(encodedHash, "$")
	if len(p) != 6 || p[0] != "" || p[1] != defaultVariant {
		return nil, fmt.Errorf("%w: invalid variant or format", ErrInvalidHash)
	}

	if !strings.HasPrefix(p[2], "v=") {
		return nil, fmt.Errorf("%w: missing version prefix", ErrInvalidHash)
	}
	v, err := strconv.ParseUint(p[2][2:], 10, 32)
	if err != nil || int(v) != defaultVersion {
		return nil, fmt.Errorf("%w: unsupported version", ErrInvalidHash)
	}

	kvParams := strings.Split(p[3], ",")
	if len(kvParams) != 3 {
		return nil, fmt.Errorf("%w: invalid parameter count", ErrInvalidHash)
	}

	var m, t, th uint64
	seen := make(map[string]bool, 3)
	for _, param := range kvParams {
		kv := strings.Split(param, "=")
		if len(kv) != 2 || seen[kv[0]] {
			return nil, fmt.Errorf("%w: invalid or duplicate parameter", ErrInvalidHash)
		}
		seen[kv[0]] = true
		val, err := strconv.ParseUint(kv[1], 10, 64)
		if err != nil {
			return nil, fmt.Errorf("%w: invalid numeric value: %w", ErrInvalidHash, err)
		}
		switch kv[0] {
		case "m":
			m = val
		case "t":
			t = val
		case "p":
			th = val
		default:
			return nil, fmt.Errorf("%w: unknown parameter %q", ErrInvalidHash, kv[0])
		}
	}

	if m == 0 || t == 0 || th == 0 {
		return nil, fmt.Errorf("%w: zero parameter value", ErrInvalidHash)
	}
	if m > maxDecodedMemory || t > maxDecodedTime || th > maxDecodedThreads {
		return nil, fmt.Errorf("%w: m=%d, t=%d, p=%d", ErrParamsOutOfRange, m, t, th)
	}

	if m < 8*1024*th {
		return nil, fmt.Errorf("%w: memory too small for parallelism", ErrInvalidHash)
	}

	salt, err := base64.RawStdEncoding.DecodeString(p[4])
	if err != nil || len(salt) < minSaltLen || len(salt) > maxSaltLen {
		return nil, fmt.Errorf("%w: invalid salt", ErrInvalidHash)
	}
	actualHash, err := base64.RawStdEncoding.DecodeString(p[5])
	if err != nil || len(actualHash) < minKeyLength || len(actualHash) > maxKeyLength {
		return nil, fmt.Errorf("%w: invalid hash digest", ErrInvalidHash)
	}

	return &hashParams{
		memory:  uint32(m),
		time:    uint32(t),
		threads: uint8(th),
		salt:    salt,
		hash:    actualHash,
	}, nil
}

func (h *hasher) acquire(ctx context.Context, waitTimeout time.Duration) error {
	select {
	case <-ctx.Done():
		return ctx.Err()
	default:
	}

	select {
	case h.semaphore <- struct{}{}:
		return nil
	default:
	}

	timer := time.NewTimer(waitTimeout)
	defer timer.Stop()

	select {
	case h.semaphore <- struct{}{}:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		select {
		case h.semaphore <- struct{}{}:
			return nil
		default:
			return ErrBusy
		}
	}
}

func (h *hasher) release() { <-h.semaphore }
