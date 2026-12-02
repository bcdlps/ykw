package conf

import (
	"errors"
	"log/slog"
	"strings"
)

func logKeyRotation(oldCfg, newCfg *Config) {
	if oldCfg == nil || newCfg == nil {
		return
	}
	if oldCfg.Cookie.Secret != newCfg.Cookie.Secret {
		slog.Info("cookie secret rotated", "previous_count", len(newCfg.Cookie.PreviousSecrets))
	}
	if oldCfg.Crypto.MasterKey != newCfg.Crypto.MasterKey {
		slog.Info("crypto master key rotated", "previous_count", len(newCfg.Crypto.PreviousKeys))
	}
	if oldCfg.Hash.MACSecret != newCfg.Hash.MACSecret {
		slog.Info("hash mac secret rotated", "previous_count", len(newCfg.Hash.PreviousSecrets))
	}
	if oldCfg.JWT.FingerprintSecret != newCfg.JWT.FingerprintSecret {
		slog.Info("jwt fingerprint secret rotated", "previous_count", len(newCfg.JWT.PreviousSecrets))
	}
}

func rotateKeySlice(currentKey string, previousKeys []string) []string {
	next := make([]string, 0, maxPreviousKeys)
	if trimmed := strings.TrimSpace(currentKey); trimmed != "" {
		next = append(next, trimmed)
	}
	for _, k := range previousKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" || trimmed == strings.TrimSpace(currentKey) {
			continue
		}
		if len(next) >= maxPreviousKeys {
			break
		}
		next = append(next, trimmed)
	}
	return next
}

func RotateSecrets(
	cfg *Config,
	newCookieSecret string,
	newMasterKey string,
	newMACSecret string,
	newJWTFingerprintSecret string,
) error {
	if cfg == nil {
		return errors.New("config cannot be nil")
	}

	if newCookieSecret != "" {
		cfg.Cookie.PreviousSecrets = rotateKeySlice(cfg.Cookie.Secret, cfg.Cookie.PreviousSecrets)
		cfg.Cookie.Secret = newCookieSecret
	}
	if newMasterKey != "" {
		cfg.Crypto.PreviousKeys = rotateKeySlice(cfg.Crypto.MasterKey, cfg.Crypto.PreviousKeys)
		cfg.Crypto.MasterKey = newMasterKey
	}
	if newMACSecret != "" {
		cfg.Hash.PreviousSecrets = rotateKeySlice(cfg.Hash.MACSecret, cfg.Hash.PreviousSecrets)
		cfg.Hash.MACSecret = newMACSecret
	}
	if newJWTFingerprintSecret != "" {
		cfg.JWT.PreviousSecrets = rotateKeySlice(cfg.JWT.FingerprintSecret, cfg.JWT.PreviousSecrets)
		cfg.JWT.FingerprintSecret = newJWTFingerprintSecret
	}

	return cfg.validate()
}
