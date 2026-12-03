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
	if oldCfg.JWT.SigningSecret != newCfg.JWT.SigningSecret {
		slog.Info("jwt signing secret rotated", "previous_count", len(newCfg.JWT.PreviousSigningSecrets))
	}
	if oldCfg.JWT.FingerprintSecret != newCfg.JWT.FingerprintSecret {
		slog.Info("jwt fingerprint secret rotated", "previous_count", len(newCfg.JWT.PreviousFingerprintSecrets))
	}
}

func prependRotatedKey(retiredKey string, previousKeys []string) []string {
	next := make([]string, 0, maxPreviousKeys)
	retired := strings.TrimSpace(retiredKey)
	if retired != "" {
		next = append(next, retired)
	}
	for _, k := range previousKeys {
		trimmed := strings.TrimSpace(k)
		if trimmed == "" || trimmed == retired {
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
	newJWTSigningSecret string,
	newJWTFingerprintSecret string,
) error {
	if cfg == nil {
		return errors.New("config cannot be nil")
	}

	prevSnapshot := *cfg

	if secret := strings.TrimSpace(newCookieSecret); secret != "" {
		cfg.Cookie.PreviousSecrets = prependRotatedKey(cfg.Cookie.Secret, cfg.Cookie.PreviousSecrets)
		cfg.Cookie.Secret = secret
	}
	if key := strings.TrimSpace(newMasterKey); key != "" {
		cfg.Crypto.PreviousKeys = prependRotatedKey(cfg.Crypto.MasterKey, cfg.Crypto.PreviousKeys)
		cfg.Crypto.MasterKey = key
	}
	if secret := strings.TrimSpace(newMACSecret); secret != "" {
		cfg.Hash.PreviousSecrets = prependRotatedKey(cfg.Hash.MACSecret, cfg.Hash.PreviousSecrets)
		cfg.Hash.MACSecret = secret
	}
	if secret := strings.TrimSpace(newJWTSigningSecret); secret != "" {
		cfg.JWT.PreviousSigningSecrets = prependRotatedKey(cfg.JWT.SigningSecret, cfg.JWT.PreviousSigningSecrets)
		cfg.JWT.SigningSecret = secret
	}
	if secret := strings.TrimSpace(newJWTFingerprintSecret); secret != "" {
		cfg.JWT.PreviousFingerprintSecrets = prependRotatedKey(cfg.JWT.FingerprintSecret, cfg.JWT.PreviousFingerprintSecrets)
		cfg.JWT.FingerprintSecret = secret
	}

	if err := cfg.validate(); err != nil {
		*cfg = prevSnapshot
		return err
	}

	logKeyRotation(&prevSnapshot, cfg)
	return nil
}
