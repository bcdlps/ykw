package conf

import (
	"errors"
	"path/filepath"
	"sync"
	"sync/atomic"
)

const (
	minRSABits         = 2048
	minMACSecretLen    = 32
	maxMACSecretLen    = 64
	minJWTMACSecretLen = 32
	maxJWTMACSecretLen = 64
	minCookieSecretLen = 32
	maxPreviousKeys    = 5

	dataDir        = "data"
	configFileName = "config.json"
)

type Config struct {
	HTTP     HTTP     `json:"http"`
	CORS     CORS     `json:"cors"`
	Cookie   Cookie   `json:"cookie"`
	Crypto   Crypto   `json:"crypto"`
	Hash     Hash     `json:"hash"`
	JWT      JWT      `json:"jwt"`
	GLog     GLog     `json:"glog"`
	Password Password `json:"password"`
	Database Database `json:"database"`
	Redis    Redis    `json:"redis"`
}

func (c *Config) validate() error {
	if c == nil {
		return errors.New("config is nil")
	}
	if err := c.HTTP.validate(); err != nil {
		return err
	}
	if err := c.CORS.validate(); err != nil {
		return err
	}
	if err := c.Cookie.validate(); err != nil {
		return err
	}
	if err := c.Crypto.validate(); err != nil {
		return err
	}
	if err := c.Hash.validate(); err != nil {
		return err
	}
	if err := c.JWT.validate(); err != nil {
		return err
	}
	if err := c.GLog.validate(); err != nil {
		return err
	}
	if err := c.Password.validate(); err != nil {
		return err
	}
	if err := c.Database.validate(); err != nil {
		return err
	}
	if err := c.Redis.validate(); err != nil {
		return err
	}
	return nil
}

var (
	currentConf  atomic.Pointer[Config]
	fallbackOnce sync.Once
	fallbackConf *Config

	reloadMu    sync.Mutex
	changeMu    sync.RWMutex
	changeHooks []func(oldCfg, newCfg *Config)
)

func configPath() string {
	return filepath.Join(dataDir, configFileName)
}

func setConf(c *Config) {
	currentConf.Store(c)
}

func Get() *Config {
	if c := currentConf.Load(); c != nil {
		return c
	}
	fallbackOnce.Do(func() {
		fallbackConf = defaultConfig()
	})
	return fallbackConf
}
