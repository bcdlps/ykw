package conf

import (
	"bcdlps/ykw/pkg/fileutil"
	"bcdlps/ykw/pkg/random"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"time"
)

func defaultConfig() *Config {
	return &Config{
		HTTP: HTTP{
			Addr:              ":2026",
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       time.Minute,
			ShutdownTimeout:   30 * time.Second,
			ReadHeaderTimeout: 5 * time.Second,
			MaxHeaderBytes:    1 << 20,
			MaxBodyBytes:      4 << 20,
		},
		CORS: CORS{
			AllowedOrigins:   []string{"*"},
			AllowedMethods:   []string{"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
			AllowedHeaders:   []string{"Content-Type", "Authorization", RequestIDHeader},
			ExposedHeaders:   []string{RequestIDHeader},
			AllowCredentials: false,
			MaxAgeSeconds:    600,
		},
		Cookie: Cookie{
			Domain:          "",
			Path:            "/",
			SameSite:        "lax",
			HttpOnly:        true,
			Secure:          false,
			Secret:          random.MustAlphanumeric(32),
			PreviousSecrets: nil,
		},
		Crypto: Crypto{
			MasterKey:    random.MustAlphanumeric(32),
			PreviousKeys: nil,
			RSABits:      minRSABits,
		},
		Hash: Hash{
			MACSecret:       random.MustAlphanumeric(32),
			PreviousSecrets: nil,
		},
		JWT: JWT{
			Issuer:                     "ykw",
			Audience:                   "ykw-client",
			Leeway:                     5 * time.Second,
			AccessTokenTTL:             15 * time.Minute,
			RefreshTokenTTL:            7 * 24 * time.Hour,
			SigningSecret:              random.MustAlphanumeric(32),
			PreviousSigningSecrets:     nil,
			FingerprintSecret:          random.MustAlphanumeric(32),
			PreviousFingerprintSecrets: nil,
			EnforceFingerprint:         true,
		},
		GLog: GLog{
			FilePath:   "data/logs/app.log",
			Level:      slog.LevelInfo,
			BufferSize: 16384,
			MaxSizeMB:  100,
			MaxBackups: 7,
		},
		Password: Password{
			Time:           3,
			Memory:         1 << 15,
			Threads:        2,
			KeyLength:      32,
			SaltLen:        16,
			MaxConcurrency: 8,
			WaitTimeout:    5 * time.Second,
		},
		Database: Database{
			Type:            DBDriverMySQL,
			Host:            "127.0.0.1",
			Port:            3306,
			User:            "root",
			Password:        "",
			Database:        "ykw",
			MaxOpenConns:    25,
			MaxIdleConns:    25,
			ConnMaxLifetime: 3 * time.Minute,
			ConnMaxIdleTime: 1 * time.Minute,
			ConnectTimeout:  5 * time.Second,
			ReadTimeout:     10 * time.Second,
			WriteTimeout:    10 * time.Second,
		},
		Redis: Redis{
			Addr:            "127.0.0.1:6379",
			Password:        "",
			DB:              0,
			Prefix:          "ykw",
			PoolSize:        25,
			MinIdleConns:    5,
			MaxIdleConns:    25,
			MaxRetries:      2,
			DialTimeout:     5 * time.Second,
			ReadTimeout:     10 * time.Second,
			WriteTimeout:    10 * time.Second,
			PoolTimeout:     5 * time.Second,
			ConnMaxIdleTime: 1 * time.Minute,
			ConnMaxLifetime: 3 * time.Minute,
		},
	}
}

func OnChange(fn func(oldCfg, newCfg *Config)) {
	if fn == nil {
		return
	}
	changeMu.Lock()
	defer changeMu.Unlock()
	changeHooks = append(changeHooks, fn)
}

func notifyChange(oldCfg, newCfg *Config) {
	changeMu.RLock()
	hooks := append([]func(oldCfg, newCfg *Config){}, changeHooks...)
	changeMu.RUnlock()

	for _, fn := range hooks {
		fn(oldCfg, newCfg)
	}
}

func Load() error {
	path := configPath()

	var cfg Config
	err := fileutil.ReadJSON(path, &cfg)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("load config from %q failed: %w", path, err)
		}

		def := defaultConfig()
		if err := def.validate(); err != nil {
			return fmt.Errorf("invalid default config: %w", err)
		}
		if err := fileutil.WriteJSON(path, def); err != nil {
			return fmt.Errorf("write default config to %q failed: %w", path, err)
		}

		setConf(def)
		return nil
	}

	if err := cfg.validate(); err != nil {
		return fmt.Errorf("validate config %q failed: %w", path, err)
	}

	setConf(&cfg)
	return nil
}

func validateHotReloadable(oldCfg, newCfg *Config) error {
	if oldCfg == nil || newCfg == nil {
		return nil
	}
	if oldCfg.HTTP.Addr != newCfg.HTTP.Addr {
		return fmt.Errorf("http.addr changed from %q to %q: restart required", oldCfg.HTTP.Addr, newCfg.HTTP.Addr)
	}
	if oldCfg.GLog.FilePath != newCfg.GLog.FilePath {
		return fmt.Errorf("glog.file_path changed from %q to %q: restart required", oldCfg.GLog.FilePath, newCfg.GLog.FilePath)
	}
	return nil
}

func Reload() error {
	reloadMu.Lock()
	defer reloadMu.Unlock()

	path := configPath()

	var cfg Config
	if err := fileutil.ReadJSON(path, &cfg); err != nil {
		return fmt.Errorf("reload config from %q failed: %w", path, err)
	}
	if err := cfg.validate(); err != nil {
		return fmt.Errorf("validate reloaded config %q failed: %w", path, err)
	}

	oldCfg := currentConf.Load()
	if err := validateHotReloadable(oldCfg, &cfg); err != nil {
		return err
	}

	setConf(&cfg)
	logKeyRotation(oldCfg, &cfg)
	notifyChange(oldCfg, &cfg)
	return nil
}
