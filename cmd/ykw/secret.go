package main

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/daemon"
	"bcdlps/ykw/pkg/fileutil"
	"bcdlps/ykw/pkg/random"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
)

const (
	secretTargetCookie = "cookie"
	secretTargetJWT    = "jwt"
	secretTargetHash   = "hash"
	secretTargetCrypto = "crypto"
	secretTargetAll    = "all"

	defaultSecretLen      = 32
	maxRotatedHistoryKeys = 5
)

func runRotateSecret(rawTarget string) error {
	targets, err := parseSecretTargets(rawTarget)
	if err != nil {
		return err
	}

	if err := conf.Load(); err != nil {
		return fmt.Errorf("load current config: %w", err)
	}

	nextCfg := cloneConfig(conf.Get())

	for _, target := range targets {
		switch target {
		case secretTargetCookie:
			nextCfg.Cookie.PreviousSecrets = prependRotatedKey(nextCfg.Cookie.Secret, nextCfg.Cookie.PreviousSecrets, maxRotatedHistoryKeys)
			nextCfg.Cookie.Secret = random.MustAlphanumeric(defaultSecretLen)
		case secretTargetJWT:
			nextCfg.JWT.PreviousSigningSecrets = prependRotatedKey(nextCfg.JWT.SigningSecret, nextCfg.JWT.PreviousSigningSecrets, maxRotatedHistoryKeys)
			nextCfg.JWT.SigningSecret = random.MustAlphanumeric(defaultSecretLen)
			nextCfg.JWT.PreviousFingerprintSecrets = prependRotatedKey(nextCfg.JWT.FingerprintSecret, nextCfg.JWT.PreviousFingerprintSecrets, maxRotatedHistoryKeys)
			nextCfg.JWT.FingerprintSecret = random.MustAlphanumeric(defaultSecretLen)
		case secretTargetHash:
			nextCfg.Hash.PreviousSecrets = prependRotatedKey(nextCfg.Hash.MACSecret, nextCfg.Hash.PreviousSecrets, maxRotatedHistoryKeys)
			nextCfg.Hash.MACSecret = random.MustAlphanumeric(defaultSecretLen)
		case secretTargetCrypto:
			nextCfg.Crypto.PreviousKeys = prependRotatedKey(nextCfg.Crypto.MasterKey, nextCfg.Crypto.PreviousKeys, maxRotatedHistoryKeys)
			nextCfg.Crypto.MasterKey = random.MustAlphanumeric(defaultSecretLen)
		}
	}

	cfgPath := filepath.Join("data", "config.json")
	if err := fileutil.WriteJSON(cfgPath, nextCfg); err != nil {
		return fmt.Errorf("write updated config: %w", err)
	}

	fmt.Printf("rotated secrets: %s (previous keys retained up to %d)\n", strings.Join(targets, ", "), maxRotatedHistoryKeys)
	if pid, running := daemon.ReadRunningPID(); running {
		fmt.Printf("note: server/daemon is running (pid=%d); reload config to apply in-memory changes\n", pid)
	}
	return nil
}

func parseSecretTargets(raw string) ([]string, error) {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(raw)), ",")
	if len(parts) == 0 || (len(parts) == 1 && parts[0] == "") {
		return nil, errors.New("secret target cannot be empty")
	}

	seen := make(map[string]struct{}, len(parts))
	var ordered []string

	addTarget := func(name string) {
		if _, ok := seen[name]; !ok {
			seen[name] = struct{}{}
			ordered = append(ordered, name)
		}
	}

	for _, p := range parts {
		item := strings.TrimSpace(p)
		if item == "" {
			continue
		}
		switch item {
		case secretTargetAll:
			addTarget(secretTargetCookie)
			addTarget(secretTargetJWT)
			addTarget(secretTargetHash)
			addTarget(secretTargetCrypto)
		case secretTargetCookie, secretTargetJWT, secretTargetHash, secretTargetCrypto:
			addTarget(item)
		default:
			return nil, fmt.Errorf("unsupported secret target %q (expected cookie, jwt, hash, crypto, or all)", item)
		}
	}

	if len(ordered) == 0 {
		return nil, errors.New("no valid secret target specified")
	}
	return ordered, nil
}

func prependRotatedKey(current string, history []string, maxKeep int) []string {
	next := make([]string, 0, len(history)+1)
	if current != "" {
		next = append(next, current)
	}
	for _, k := range history {
		if k != "" && k != current {
			next = append(next, k)
		}
	}
	if maxKeep > 0 && len(next) > maxKeep {
		next = next[:maxKeep]
	}
	return next
}

func cloneConfig(src *conf.Config) *conf.Config {
	if src == nil {
		return nil
	}
	cp := *src
	cp.CORS.AllowedOrigins = append([]string(nil), src.CORS.AllowedOrigins...)
	cp.CORS.AllowedMethods = append([]string(nil), src.CORS.AllowedMethods...)
	cp.CORS.AllowedHeaders = append([]string(nil), src.CORS.AllowedHeaders...)
	cp.CORS.ExposedHeaders = append([]string(nil), src.CORS.ExposedHeaders...)
	cp.Cookie.PreviousSecrets = append([]string(nil), src.Cookie.PreviousSecrets...)
	cp.Crypto.PreviousKeys = append([]string(nil), src.Crypto.PreviousKeys...)
	cp.Hash.PreviousSecrets = append([]string(nil), src.Hash.PreviousSecrets...)
	cp.JWT.PreviousSigningSecrets = append([]string(nil), src.JWT.PreviousSigningSecrets...)
	cp.JWT.PreviousFingerprintSecrets = append([]string(nil), src.JWT.PreviousFingerprintSecrets...)
	return &cp
}
