package cryptoutil

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"fmt"
	"io"

	"github.com/google/uuid"
)

const DefaultRSABits = 2048

var (
	ErrInvalidKey         = errors.New("invalid key: must be 16, 24, or 32 bytes")
	ErrCiphertextTooShort = errors.New("ciphertext is too short or corrupted")
	ErrTooManyAAD         = errors.New("at most one additionalData value is allowed")
	ErrDecryptFailed      = errors.New("decryption failed: invalid key or tampered data")
	ErrBase64DecodeFailed = errors.New("base64 decode failed")
	ErrInvalidRSABits     = errors.New("invalid rsa key size: must be at least 2048 bits")
)

func validKeyLen(k []byte) bool {
	switch len(k) {
	case 16, 24, 32:
		return true
	default:
		return false
	}
}

func resolveAAD(additionalData [][]byte) ([]byte, error) {
	switch len(additionalData) {
	case 0:
		return nil, nil
	case 1:
		return additionalData[0], nil
	default:
		return nil, ErrTooManyAAD
	}
}

func newGCM(masterKey []byte) (cipher.AEAD, error) {
	if !validKeyLen(masterKey) {
		return nil, ErrInvalidKey
	}
	block, err := aes.NewCipher(masterKey)
	if err != nil {
		return nil, fmt.Errorf("failed to create cipher: %w", err)
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("failed to create gcm: %w", err)
	}
	return gcm, nil
}

func Encrypt(plaintext []byte, masterKey []byte, additionalData ...[]byte) ([]byte, error) {
	aad, err := resolveAAD(additionalData)
	if err != nil {
		return nil, err
	}

	gcm, err := newGCM(masterKey)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, fmt.Errorf("failed to generate nonce: %w", err)
	}

	dst := make([]byte, 0, len(nonce)+len(plaintext)+gcm.Overhead())
	dst = append(dst, nonce...)

	return gcm.Seal(dst, nonce, plaintext, aad), nil
}

func Decrypt(ciphertext []byte, masterKey []byte, additionalData ...[]byte) ([]byte, error) {
	aad, err := resolveAAD(additionalData)
	if err != nil {
		return nil, err
	}

	gcm, err := newGCM(masterKey)
	if err != nil {
		return nil, err
	}

	nonceSize := gcm.NonceSize()
	if len(ciphertext) < nonceSize {
		return nil, ErrCiphertextTooShort
	}

	nonce, actualCiphertext := ciphertext[:nonceSize], ciphertext[nonceSize:]

	plaintext, err := gcm.Open(nil, nonce, actualCiphertext, aad)
	if err != nil {
		return nil, ErrDecryptFailed
	}
	return plaintext, nil
}

func EncryptToString(plaintext string, masterKey []byte, additionalData ...[]byte) (string, error) {
	ciphertext, err := Encrypt([]byte(plaintext), masterKey, additionalData...)
	if err != nil {
		return "", err
	}
	return base64.StdEncoding.EncodeToString(ciphertext), nil
}

func DecryptFromString(cipherTextStr string, masterKey []byte, additionalData ...[]byte) (string, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(cipherTextStr)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBase64DecodeFailed, err)
	}

	plaintext, err := Decrypt(ciphertext, masterKey, additionalData...)
	if err != nil {
		return "", err
	}
	return string(plaintext), nil
}

type GeneratedKeypair struct {
	Kid                 uuid.UUID
	PubPEM              string
	EncryptedPrivBase64 string
}

func GenerateRSAKeypair(masterKey []byte) (*GeneratedKeypair, error) {
	return GenerateRSAKeypairWithBits(masterKey, DefaultRSABits)
}

func GenerateRSAKeypairWithBits(masterKey []byte, bits int) (*GeneratedKeypair, error) {
	if bits < DefaultRSABits {
		return nil, ErrInvalidRSABits
	}
	if !validKeyLen(masterKey) {
		return nil, ErrInvalidKey
	}

	priv, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		return nil, fmt.Errorf("failed to generate rsa key: %w", err)
	}

	pubDER, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal public key: %w", err)
	}
	pubPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubDER,
	}))

	privDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("failed to marshal private key: %w", err)
	}
	privPEM := string(pem.EncodeToMemory(&pem.Block{
		Type:  "PRIVATE KEY",
		Bytes: privDER,
	}))

	kid := uuid.New()

	encryptedBytes, err := Encrypt([]byte(privPEM), masterKey, kid[:])
	if err != nil {
		return nil, err
	}

	return &GeneratedKeypair{
		Kid:                 kid,
		PubPEM:              pubPEM,
		EncryptedPrivBase64: base64.StdEncoding.EncodeToString(encryptedBytes),
	}, nil
}

func DecryptPrivateKey(encryptedBase64 string, masterKey []byte, kid uuid.UUID) (string, error) {
	ciphertext, err := base64.StdEncoding.DecodeString(encryptedBase64)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrBase64DecodeFailed, err)
	}

	plaintextBytes, err := Decrypt(ciphertext, masterKey, kid[:])
	if err != nil {
		return "", err
	}
	return string(plaintextBytes), nil
}
