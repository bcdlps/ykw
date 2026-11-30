package conf

import (
	"bcdlps/ykw/pkg/fileutil"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"time"
)

type HTTP struct {
	Addr              string        `json:"addr"`
	ReadTimeout       time.Duration `json:"read_timeout"`
	WriteTimeout      time.Duration `json:"write_timeout"`
	IdleTimeout       time.Duration `json:"idle_timeout"`
	ReadHeaderTimeout time.Duration `json:"read_header_timeout"`
	ShutdownTimeout   time.Duration `json:"shutdown_timeout"`
	MaxHeaderBytes    int           `json:"max_header_bytes"`
	MaxBodyBytes      int64         `json:"max_body_bytes"`
	MaxConnections    int           `json:"max_connections"`
}

func (h *HTTP) validate() error {
	addr := strings.TrimSpace(h.Addr)
	if addr == "" {
		return errors.New("http.addr cannot be empty")
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid http.addr %q: %w", h.Addr, err)
	}

	if strings.ContainsAny(host, " \t\r\n/\\") {
		return fmt.Errorf("invalid http.addr host %q", host)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid http.port %q: must be between 1 and 65535", portStr)
	}

	if h.ReadTimeout <= 0 {
		return fmt.Errorf("http.read_timeout must be greater than 0, got %s", h.ReadTimeout)
	}

	if h.WriteTimeout <= 0 {
		return fmt.Errorf("http.write_timeout must be greater than 0, got %s", h.WriteTimeout)
	}

	if h.IdleTimeout <= 0 {
		return fmt.Errorf("http.idle_timeout must be greater than 0, got %s", h.IdleTimeout)
	}

	if h.ShutdownTimeout <= 0 {
		return fmt.Errorf("http.shutdown_timeout must be greater than 0, got %s", h.ShutdownTimeout)
	}

	if h.MaxConnections < 0 {
		return fmt.Errorf("http.max_connections must be non-negative, got %d", h.MaxConnections)
	}

	if h.ReadHeaderTimeout <= 0 {
		return fmt.Errorf("http.read_header_timeout must be greater than 0, got %s", h.ReadHeaderTimeout)
	}

	if h.ReadHeaderTimeout > h.ReadTimeout {
		return fmt.Errorf(
			"http.read_header_timeout (%s) cannot be greater than http.read_timeout (%s)",
			h.ReadHeaderTimeout,
			h.ReadTimeout,
		)
	}

	if h.MaxHeaderBytes < 1024 || h.MaxHeaderBytes > 64<<20 {
		return fmt.Errorf("http.max_header_bytes must be between 1024 and 67108864, got %d", h.MaxHeaderBytes)
	}

	if h.MaxBodyBytes < 0 || h.MaxBodyBytes > 1<<40 {
		return fmt.Errorf("http.max_body_bytes must be non-negative and less than 1TiB, got %d", h.MaxBodyBytes)
	}

	return nil
}

type Config struct {
	HTTP HTTP `json:"http"`
}

func (c *Config) validate() error {
	if c == nil {
		return errors.New("config is nil")
	}

	if err := c.HTTP.validate(); err != nil {
		return err
	}

	return nil
}

var currentConf atomic.Pointer[Config]

const (
	dataDir        = "data"
	configFileName = "config.json"
)

func configPath() string {
	return filepath.Join(dataDir, configFileName)
}

func defaultConfig() *Config {
	return &Config{
		HTTP: HTTP{
			Addr:              ":2026",
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      10 * time.Second,
			IdleTimeout:       time.Minute,
			ShutdownTimeout:   30 * time.Second,
			ReadHeaderTimeout: 5 * time.Second,
			MaxHeaderBytes:    1 << 20, // 1MB
			MaxBodyBytes:      4 << 20, // 4MB
		},
	}
}

func setConf(c *Config) {
	currentConf.Store(c)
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

func Get() *Config {
	if c := currentConf.Load(); c != nil {
		return c
	}
	return defaultConfig()
}
