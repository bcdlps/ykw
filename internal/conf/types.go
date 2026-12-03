package conf

import (
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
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

type CORS struct {
	AllowedOrigins   []string `json:"allowed_origins"`
	AllowedMethods   []string `json:"allowed_methods"`
	AllowedHeaders   []string `json:"allowed_headers"`
	ExposedHeaders   []string `json:"exposed_headers"`
	AllowCredentials bool     `json:"allow_credentials"`
	MaxAgeSeconds    int      `json:"max_age_seconds"`
}

func (c *CORS) validate() error {
	if c == nil {
		return errors.New("cors config is nil")
	}
	if len(c.AllowedOrigins) == 0 {
		return errors.New("cors.allowed_origins cannot be empty")
	}
	if c.MaxAgeSeconds < 0 {
		return fmt.Errorf("cors.max_age_seconds must be non-negative, got %d", c.MaxAgeSeconds)
	}

	hasWildcardOrigin := false
	for _, rawOrigin := range c.AllowedOrigins {
		origin := strings.TrimSpace(rawOrigin)
		if origin == "" {
			return errors.New("cors.allowed_origins cannot contain empty origin")
		}
		if origin == "*" {
			hasWildcardOrigin = true
			continue
		}

		parsed, err := url.Parse(origin)
		if err != nil {
			return fmt.Errorf("invalid cors origin %q: %w", rawOrigin, err)
		}
		if parsed.Scheme != "http" && parsed.Scheme != "https" {
			return fmt.Errorf("invalid cors origin scheme %q: must be http or https", rawOrigin)
		}
		if parsed.Host == "" {
			return fmt.Errorf("invalid cors origin %q: missing host", rawOrigin)
		}
		if parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" {
			return fmt.Errorf("invalid cors origin %q: must not include path, query, or fragment", rawOrigin)
		}
	}

	if hasWildcardOrigin && c.AllowCredentials {
		return errors.New("cors.allow_credentials cannot be true when allowed_origins contains '*'")
	}

	for _, m := range c.AllowedMethods {
		if strings.TrimSpace(m) == "" {
			return errors.New("cors.allowed_methods cannot contain empty method")
		}
	}
	for _, h := range c.AllowedHeaders {
		if strings.TrimSpace(h) == "" {
			return errors.New("cors.allowed_headers cannot contain empty header")
		}
	}
	for _, h := range c.ExposedHeaders {
		if strings.TrimSpace(h) == "" {
			return errors.New("cors.exposed_headers cannot contain empty header")
		}
	}

	return nil
}

type Cookie struct {
	Domain          string   `json:"domain"`
	Path            string   `json:"path"`
	SameSite        string   `json:"same_site"`
	HttpOnly        bool     `json:"http_only"`
	Secure          bool     `json:"secure"`
	Secret          string   `json:"secret"`
	PreviousSecrets []string `json:"previous_secrets"`
}

func (c *Cookie) validate() error {
	if c == nil {
		return errors.New("cookie config is nil")
	}

	path := c.EffectivePath()
	if !strings.HasPrefix(path, "/") {
		return fmt.Errorf("cookie.path must start with '/', got %q", c.Path)
	}
	if strings.ContainsAny(path, ";\r\n") {
		return fmt.Errorf("cookie.path contains invalid characters: %q", c.Path)
	}

	domain := c.EffectiveDomain()
	if domain != "" && strings.ContainsAny(domain, ";\r\n/\\") {
		return fmt.Errorf("cookie.domain contains invalid characters: %q", c.Domain)
	}

	switch strings.ToLower(strings.TrimSpace(c.SameSite)) {
	case "", "default", "lax", "strict":
	case "none":
		if !c.Secure {
			return errors.New("cookie.secure must be true when cookie.same_site is none")
		}
	default:
		return fmt.Errorf("invalid cookie.same_site %q", c.SameSite)
	}

	if c.Secret != "" {
		if err := validateCookieSecretValue(c.Secret); err != nil {
			return fmt.Errorf("cookie.secret %w", err)
		}
	}
	if err := validateKeySlice("cookie.previous_secrets", c.PreviousSecrets, validateCookieSecretValue); err != nil {
		return err
	}

	return nil
}

func (c *Cookie) EffectivePath() string {
	p := strings.TrimSpace(c.Path)
	if p == "" {
		return "/"
	}
	return p
}

func (c *Cookie) EffectiveDomain() string {
	return strings.TrimSpace(c.Domain)
}

func (c *Cookie) EffectiveSameSite() http.SameSite {
	switch strings.ToLower(strings.TrimSpace(c.SameSite)) {
	case "lax":
		return http.SameSiteLaxMode
	case "strict":
		return http.SameSiteStrictMode
	case "none":
		return http.SameSiteNoneMode
	default:
		return http.SameSiteDefaultMode
	}
}

func (c *Cookie) EffectiveSecure() bool {
	if c.EffectiveSameSite() == http.SameSiteNoneMode {
		return true
	}
	return c.Secure
}

func (c *Cookie) AllSecrets() []string {
	if c == nil {
		return nil
	}
	secrets := make([]string, 0, 1+len(c.PreviousSecrets))
	if c.Secret != "" {
		secrets = append(secrets, c.Secret)
	}
	secrets = append(secrets, c.PreviousSecrets...)
	return secrets
}

type Crypto struct {
	MasterKey    string   `json:"master_key"`
	PreviousKeys []string `json:"previous_keys"`
	RSABits      int      `json:"rsa_bits"`
}

func (c *Crypto) validate() error {
	if c == nil {
		return errors.New("crypto config is nil")
	}
	if c.MasterKey == "" {
		return errors.New("crypto.master_key cannot be empty")
	}
	if err := validateMasterKeyValue(c.MasterKey); err != nil {
		return fmt.Errorf("crypto.master_key %w", err)
	}
	if err := validateKeySlice("crypto.previous_keys", c.PreviousKeys, validateMasterKeyValue); err != nil {
		return err
	}
	if c.RSABits != 0 && c.RSABits < minRSABits {
		return fmt.Errorf("crypto.rsa_bits must be at least %d when set, got %d", minRSABits, c.RSABits)
	}
	return nil
}

func (c *Crypto) EffectiveRSABits() int {
	if c == nil || c.RSABits <= 0 {
		return minRSABits
	}
	return c.RSABits
}

func (c *Crypto) AllMasterKeys() []string {
	if c == nil {
		return nil
	}
	keys := make([]string, 0, 1+len(c.PreviousKeys))
	if c.MasterKey != "" {
		keys = append(keys, c.MasterKey)
	}
	keys = append(keys, c.PreviousKeys...)
	return keys
}

type Hash struct {
	MACSecret       string   `json:"mac_secret"`
	PreviousSecrets []string `json:"previous_secrets"`
}

func (h *Hash) validate() error {
	if h == nil {
		return errors.New("hash config is nil")
	}
	if h.MACSecret != "" {
		if err := validateMACSecretValue(h.MACSecret); err != nil {
			return fmt.Errorf("hash.mac_secret %w", err)
		}
	}
	if err := validateKeySlice("hash.previous_secrets", h.PreviousSecrets, validateMACSecretValue); err != nil {
		return err
	}
	return nil
}

func (h *Hash) AllSecrets() []string {
	if h == nil {
		return nil
	}
	secrets := make([]string, 0, 1+len(h.PreviousSecrets))
	if h.MACSecret != "" {
		secrets = append(secrets, h.MACSecret)
	}
	secrets = append(secrets, h.PreviousSecrets...)
	return secrets
}

type JWT struct {
	Issuer                     string        `json:"issuer"`
	Audience                   string        `json:"audience"`
	Leeway                     time.Duration `json:"leeway"`
	AccessTokenTTL             time.Duration `json:"access_token_ttl"`
	RefreshTokenTTL            time.Duration `json:"refresh_token_ttl"`
	SigningSecret              string        `json:"signing_secret"`
	PreviousSigningSecrets     []string      `json:"previous_signing_secrets"`
	FingerprintSecret          string        `json:"fingerprint_secret"`
	PreviousFingerprintSecrets []string      `json:"previous_fingerprint_secrets"`
	EnforceFingerprint         bool          `json:"enforce_fingerprint"`
}

func (j *JWT) validate() error {
	if j == nil {
		return errors.New("jwt config is nil")
	}

	if strings.TrimSpace(j.Issuer) == "" {
		return errors.New("jwt.issuer cannot be empty")
	}
	if strings.ContainsAny(j.Issuer, "\r\n") {
		return fmt.Errorf("jwt.issuer contains invalid characters: %q", j.Issuer)
	}

	if strings.TrimSpace(j.Audience) == "" {
		return errors.New("jwt.audience cannot be empty")
	}
	if strings.ContainsAny(j.Audience, "\r\n") {
		return fmt.Errorf("jwt.audience contains invalid characters: %q", j.Audience)
	}

	if j.Leeway < 0 {
		return fmt.Errorf("jwt.leeway must be non-negative, got %s", j.Leeway)
	}
	if j.AccessTokenTTL <= 0 {
		return fmt.Errorf("jwt.access_token_ttl must be greater than 0, got %s", j.AccessTokenTTL)
	}
	if j.RefreshTokenTTL <= 0 {
		return fmt.Errorf("jwt.refresh_token_ttl must be greater than 0, got %s", j.RefreshTokenTTL)
	}
	if j.RefreshTokenTTL <= j.AccessTokenTTL {
		return fmt.Errorf(
			"jwt.refresh_token_ttl (%s) must be greater than jwt.access_token_ttl (%s)",
			j.RefreshTokenTTL,
			j.AccessTokenTTL,
		)
	}

	if strings.TrimSpace(j.SigningSecret) == "" {
		return errors.New("jwt.signing_secret cannot be empty")
	}
	if err := validateJWTMACSecretValue(j.SigningSecret); err != nil {
		return fmt.Errorf("jwt.signing_secret %w", err)
	}
	if err := validateKeySlice("jwt.previous_signing_secrets", j.PreviousSigningSecrets, validateJWTMACSecretValue); err != nil {
		return err
	}

	if strings.TrimSpace(j.FingerprintSecret) != "" {
		if err := validateJWTMACSecretValue(j.FingerprintSecret); err != nil {
			return fmt.Errorf("jwt.fingerprint_secret %w", err)
		}
	}
	if err := validateKeySlice("jwt.previous_fingerprint_secrets", j.PreviousFingerprintSecrets, validateJWTMACSecretValue); err != nil {
		return err
	}
	if j.EnforceFingerprint && strings.TrimSpace(j.FingerprintSecret) == "" {
		return errors.New("jwt.fingerprint_secret cannot be empty when jwt.enforce_fingerprint is true")
	}

	return nil
}

func (j *JWT) AllSigningSecrets() []string {
	if j == nil {
		return nil
	}
	secrets := make([]string, 0, 1+len(j.PreviousSigningSecrets))
	if j.SigningSecret != "" {
		secrets = append(secrets, j.SigningSecret)
	}
	secrets = append(secrets, j.PreviousSigningSecrets...)
	return secrets
}

func (j *JWT) AllFingerprintSecrets() []string {
	if j == nil {
		return nil
	}
	secrets := make([]string, 0, 1+len(j.PreviousFingerprintSecrets))
	if j.FingerprintSecret != "" {
		secrets = append(secrets, j.FingerprintSecret)
	}
	secrets = append(secrets, j.PreviousFingerprintSecrets...)
	return secrets
}

func validateKeySlice(field string, keys []string, validator func(string) error) error {
	if len(keys) > maxPreviousKeys {
		return fmt.Errorf("%s cannot contain more than %d keys, got %d", field, maxPreviousKeys, len(keys))
	}
	for i, k := range keys {
		if strings.TrimSpace(k) == "" {
			return fmt.Errorf("%s[%d] cannot be empty", field, i)
		}
		if err := validator(k); err != nil {
			return fmt.Errorf("%s[%d] %w", field, i, err)
		}
	}
	return nil
}

func validateCookieSecretValue(secret string) error {
	if !isASCIIString(secret) {
		return errors.New("must contain only ASCII characters")
	}
	if len(secret) < minCookieSecretLen {
		return fmt.Errorf("must be at least %d bytes, got %d", minCookieSecretLen, len(secret))
	}
	return nil
}

func validateMasterKeyValue(key string) error {
	if !isASCIIString(key) {
		return errors.New("must contain only ASCII characters")
	}
	switch len(key) {
	case 16, 24, 32:
		return nil
	default:
		return fmt.Errorf("must be 16, 24, or 32 bytes, got %d", len(key))
	}
}

func validateMACSecretValue(secret string) error {
	if !isASCIIString(secret) {
		return errors.New("must contain only ASCII characters")
	}
	return validateMACKeyBytes("secret", secret, minMACSecretLen, maxMACSecretLen)
}

func validateJWTMACSecretValue(secret string) error {
	if !isASCIIString(secret) {
		return errors.New("must contain only ASCII characters")
	}
	return validateMACKeyBytes("secret", secret, minJWTMACSecretLen, maxJWTMACSecretLen)
}

func validateMACKeyBytes(field, secret string, minLen, maxLen int) error {
	n := len(secret)
	if n < minLen {
		return fmt.Errorf("%s must be at least %d bytes, got %d", field, minLen, n)
	}
	if n > maxLen {
		return fmt.Errorf("%s must be at most %d bytes, got %d", field, maxLen, n)
	}
	return nil
}

func isASCIIString(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

type GLog struct {
	FilePath   string     `json:"file_path"`
	Level      slog.Level `json:"level"`
	BufferSize int        `json:"buffer_size"`
	MaxSizeMB  int        `json:"max_size_mb"`
	MaxBackups int        `json:"max_backups"`
}

func (g *GLog) validate() error {
	if g == nil {
		return errors.New("glog config is nil")
	}
	if !Debug && strings.TrimSpace(g.FilePath) == "" {
		return errors.New("glog.file_path cannot be empty when debug is false")
	}
	if g.BufferSize < 0 {
		return fmt.Errorf("glog.buffer_size must be non-negative, got %d", g.BufferSize)
	}
	if g.MaxSizeMB < 0 {
		return fmt.Errorf("glog.max_size_mb must be non-negative, got %d", g.MaxSizeMB)
	}
	if g.MaxSizeMB > 0 {
		const maxInt64 = int64(^uint64(0) >> 1)
		if int64(g.MaxSizeMB) > maxInt64/(1024*1024) {
			return fmt.Errorf("glog.max_size_mb exceeds int64 limit, got %d", g.MaxSizeMB)
		}
	}
	if g.MaxBackups < 0 {
		return fmt.Errorf("glog.max_backups must be non-negative, got %d", g.MaxBackups)
	}

	switch g.Level {
	case slog.LevelDebug, slog.LevelInfo, slog.LevelWarn, slog.LevelError:
	default:
		return fmt.Errorf("invalid glog.level: %d", g.Level)
	}

	return nil
}

type Password struct {
	Time           uint32        `json:"time"`
	Memory         uint32        `json:"memory"`
	Threads        uint8         `json:"threads"`
	KeyLength      uint32        `json:"key_length"`
	SaltLen        uint32        `json:"salt_len"`
	MaxConcurrency int           `json:"max_concurrency"`
	WaitTimeout    time.Duration `json:"wait_timeout"`
}

func (p *Password) validate() error {
	if p == nil {
		return errors.New("password config is nil")
	}
	if p.Time == 0 || p.Time > 100 {
		return fmt.Errorf("password.time must be between 1 and 100, got %d", p.Time)
	}
	if p.Threads == 0 || p.Threads > 64 {
		return fmt.Errorf("password.threads must be between 1 and 64, got %d", p.Threads)
	}

	minMemory := 8 * 1024 * uint32(p.Threads)
	if p.Memory < minMemory || p.Memory > 1<<20 {
		return fmt.Errorf("password.memory must be between %d and %d, got %d", minMemory, 1<<20, p.Memory)
	}
	if p.KeyLength < 16 || p.KeyLength > 128 {
		return fmt.Errorf("password.key_length must be between 16 and 128, got %d", p.KeyLength)
	}
	if p.SaltLen < 8 || p.SaltLen > 64 {
		return fmt.Errorf("password.salt_len must be between 8 and 64, got %d", p.SaltLen)
	}
	if p.MaxConcurrency <= 0 {
		return fmt.Errorf("password.max_concurrency must be greater than 0, got %d", p.MaxConcurrency)
	}
	if p.WaitTimeout <= 0 {
		return fmt.Errorf("password.wait_timeout must be greater than 0, got %s", p.WaitTimeout)
	}

	return nil
}

type Database struct {
	Type     string `json:"type"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	User     string `json:"user"`
	Password string `json:"password"`
	Database string `json:"database"`

	MaxOpenConns    int           `json:"max_open_conns"`
	MaxIdleConns    int           `json:"max_idle_conns"`
	ConnMaxLifetime time.Duration `json:"conn_max_lifetime"`
	ConnMaxIdleTime time.Duration `json:"conn_max_idle_time"`

	ConnectTimeout time.Duration `json:"connect_timeout"`
	ReadTimeout    time.Duration `json:"read_timeout"`
	WriteTimeout   time.Duration `json:"write_timeout"`
}

func (d *Database) DriverType() string {
	t := strings.ToLower(strings.TrimSpace(d.Type))
	if t == "" {
		return DBDriverMySQL
	}
	return t
}

func (d *Database) validate() error {
	if d == nil {
		return errors.New("database config is nil")
	}

	switch d.DriverType() {
	case DBDriverMySQL:
		if strings.TrimSpace(d.Host) == "" {
			return errors.New("database.host cannot be empty")
		}
		if strings.TrimSpace(d.User) == "" {
			return errors.New("database.user cannot be empty")
		}
		if strings.TrimSpace(d.Database) == "" {
			return errors.New("database.database cannot be empty")
		}
		if d.Port < 1 || d.Port > 65535 {
			return fmt.Errorf("database.port must be between 1 and 65535, got %d", d.Port)
		}
	default:
		return fmt.Errorf("unsupported database.type %q", d.Type)
	}

	if d.MaxOpenConns < 1 {
		return fmt.Errorf("database.max_open_conns must be greater than 0, got %d", d.MaxOpenConns)
	}
	if d.MaxIdleConns < 0 || d.MaxIdleConns > d.MaxOpenConns {
		return fmt.Errorf("database.max_idle_conns must be between 0 and %d, got %d", d.MaxOpenConns, d.MaxIdleConns)
	}
	if d.ConnMaxLifetime < 0 {
		return fmt.Errorf("database.conn_max_lifetime must be non-negative, got %s", d.ConnMaxLifetime)
	}
	if d.ConnMaxIdleTime < 0 {
		return fmt.Errorf("database.conn_max_idle_time must be non-negative, got %s", d.ConnMaxIdleTime)
	}
	if d.ConnectTimeout <= 0 {
		return fmt.Errorf("database.connect_timeout must be greater than 0, got %s", d.ConnectTimeout)
	}
	if d.ReadTimeout <= 0 {
		return fmt.Errorf("database.read_timeout must be greater than 0, got %s", d.ReadTimeout)
	}
	if d.WriteTimeout <= 0 {
		return fmt.Errorf("database.write_timeout must be greater than 0, got %s", d.WriteTimeout)
	}

	return nil
}

func (d *Database) DSN(multiStatements bool) (string, error) {
	if d == nil {
		return "", errors.New("database config is nil")
	}

	switch d.DriverType() {
	case DBDriverMySQL:
		params := url.Values{}
		params.Set("charset", "utf8mb4")
		params.Set("parseTime", "True")
		params.Set("loc", "UTC")
		if multiStatements {
			params.Set("multiStatements", "true")
		}

		addr := net.JoinHostPort(d.Host, strconv.Itoa(d.Port))
		return fmt.Sprintf(
			"%s:%s@tcp(%s)/%s?%s",
			d.User,
			d.Password,
			addr,
			d.Database,
			params.Encode(),
		), nil
	default:
		return "", fmt.Errorf("unsupported database.type %q", d.Type)
	}
}

type Redis struct {
	Addr            string        `json:"addr"`
	Password        string        `json:"password"`
	DB              int           `json:"db"`
	Prefix          string        `json:"prefix"`
	PoolSize        int           `json:"pool_size"`
	MinIdleConns    int           `json:"min_idle_conns"`
	MaxIdleConns    int           `json:"max_idle_conns"`
	MaxRetries      int           `json:"max_retries"`
	DialTimeout     time.Duration `json:"dial_timeout"`
	ReadTimeout     time.Duration `json:"read_timeout"`
	WriteTimeout    time.Duration `json:"write_timeout"`
	PoolTimeout     time.Duration `json:"pool_timeout"`
	ConnMaxIdleTime time.Duration `json:"conn_max_idle_time"`
	ConnMaxLifetime time.Duration `json:"conn_max_lifetime"`
}

func (r *Redis) validate() error {
	if r == nil {
		return errors.New("redis config is nil")
	}

	addr := strings.TrimSpace(r.Addr)
	if addr == "" {
		return errors.New("redis.addr cannot be empty")
	}

	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("invalid redis.addr %q: %w", r.Addr, err)
	}
	if strings.TrimSpace(host) == "" || strings.ContainsAny(host, " \t\r\n/\\") {
		return fmt.Errorf("invalid redis.addr host %q", host)
	}

	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("invalid redis.port %q: must be between 1 and 65535", portStr)
	}

	if r.DB < 0 {
		return fmt.Errorf("redis.db must be non-negative, got %d", r.DB)
	}
	if strings.ContainsAny(r.Prefix, " \t\r\n") {
		return fmt.Errorf("redis.prefix contains invalid whitespace: %q", r.Prefix)
	}
	if r.PoolSize < 1 {
		return fmt.Errorf("redis.pool_size must be greater than 0, got %d", r.PoolSize)
	}
	if r.MinIdleConns < 0 || r.MinIdleConns > r.PoolSize {
		return fmt.Errorf("redis.min_idle_conns must be between 0 and %d, got %d", r.PoolSize, r.MinIdleConns)
	}
	if r.MaxIdleConns < 0 {
		return fmt.Errorf("redis.max_idle_conns must be non-negative, got %d", r.MaxIdleConns)
	}
	if r.MaxRetries < 0 {
		return fmt.Errorf("redis.max_retries must be non-negative, got %d", r.MaxRetries)
	}
	if r.DialTimeout <= 0 {
		return fmt.Errorf("redis.dial_timeout must be greater than 0, got %s", r.DialTimeout)
	}
	if r.ReadTimeout <= 0 {
		return fmt.Errorf("redis.read_timeout must be greater than 0, got %s", r.ReadTimeout)
	}
	if r.WriteTimeout <= 0 {
		return fmt.Errorf("redis.write_timeout must be greater than 0, got %s", r.WriteTimeout)
	}
	if r.PoolTimeout < 0 {
		return fmt.Errorf("redis.pool_timeout must be non-negative, got %s", r.PoolTimeout)
	}
	if r.ConnMaxIdleTime < 0 {
		return fmt.Errorf("redis.conn_max_idle_time must be non-negative, got %s", r.ConnMaxIdleTime)
	}
	if r.ConnMaxLifetime < 0 {
		return fmt.Errorf("redis.conn_max_lifetime must be non-negative, got %s", r.ConnMaxLifetime)
	}

	return nil
}
