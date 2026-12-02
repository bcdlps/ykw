package cookieutil

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/pkg/hashutil"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

var (
	ErrInvalidSignature = errors.New("invalid signature")
	ErrMalformedValue   = errors.New("malformed signed value")
	ErrMissingSecret    = errors.New("cookie signing secret is empty")
)

var (
	defaultCookieUtil *CookieUtil
	cookieOnce        sync.Once
)

type CookieUtil struct {
	path     string
	domain   string
	sameSite http.SameSite
	httpOnly bool
	secure   bool
	secret   string
}

type Option func(*http.Cookie)

func Init(cfg conf.Cookie) error {
	var initErr error
	cookieOnce.Do(func() {
		u, err := New(cfg)
		if err != nil {
			initErr = err
			return
		}
		defaultCookieUtil = u
	})
	return initErr
}

func Default() *CookieUtil {
	if defaultCookieUtil == nil {
		panic("cookieutil not initialized")
	}
	return defaultCookieUtil
}

func New(cfg conf.Cookie) (*CookieUtil, error) {
	if strings.TrimSpace(cfg.EffectivePath()) == "" {
		return nil, errors.New("cookie path cannot be empty")
	}

	return &CookieUtil{
		path:     cfg.EffectivePath(),
		domain:   cfg.EffectiveDomain(),
		sameSite: cfg.EffectiveSameSite(),
		httpOnly: cfg.HttpOnly,
		secure:   cfg.EffectiveSecure(),
		secret:   cfg.Secret,
	}, nil
}

func WithDomain(domain string) Option {
	return func(c *http.Cookie) {
		c.Domain = domain
	}
}

func WithPath(path string) Option {
	return func(c *http.Cookie) {
		c.Path = path
	}
}

func WithSameSite(sameSite http.SameSite) Option {
	return func(c *http.Cookie) {
		c.SameSite = sameSite
	}
}

func WithHttpOnly(httpOnly bool) Option {
	return func(c *http.Cookie) {
		c.HttpOnly = httpOnly
	}
}

func WithSecure(secure bool) Option {
	return func(c *http.Cookie) {
		c.Secure = secure
	}
}

func (c *CookieUtil) baseCookie(name, value string, maxAge int, opts ...Option) *http.Cookie {
	cookie := &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     c.path,
		Domain:   c.domain,
		MaxAge:   maxAge,
		HttpOnly: c.httpOnly,
		Secure:   c.secure,
		SameSite: c.sameSite,
	}

	for _, opt := range opts {
		if opt != nil {
			opt(cookie)
		}
	}

	return cookie
}

func (c *CookieUtil) Set(w http.ResponseWriter, name, value string, maxAge int, opts ...Option) {
	if w == nil || c == nil {
		return
	}
	http.SetCookie(w, c.baseCookie(name, value, maxAge, opts...))
}

func (c *CookieUtil) Get(r *http.Request, name string) (string, error) {
	if r == nil || c == nil {
		return "", http.ErrNoCookie
	}
	cookie, err := r.Cookie(name)
	if err != nil {
		return "", err
	}
	return cookie.Value, nil
}

func (c *CookieUtil) SetSigned(w http.ResponseWriter, name, value string, maxAge int, opts ...Option) error {
	if c == nil {
		return errors.New("cookie util is nil")
	}
	if len(c.secret) == 0 {
		return ErrMissingSecret
	}

	sig, err := hashutil.MAC256Hex([]byte(value), []byte(c.secret))
	if err != nil {
		return fmt.Errorf("sign cookie value: %w", err)
	}

	c.Set(w, name, value+"."+sig, maxAge, opts...)
	return nil
}

func (c *CookieUtil) GetSigned(r *http.Request, name string) (string, error) {
	if c == nil {
		return "", errors.New("cookie util is nil")
	}
	if len(c.secret) == 0 {
		return "", ErrMissingSecret
	}

	val, err := c.Get(r, name)
	if err != nil {
		return "", err
	}

	sep := strings.LastIndex(val, ".")
	if sep <= 0 || sep == len(val)-1 {
		return "", ErrMalformedValue
	}

	value, sig := val[:sep], val[sep+1:]
	if !hashutil.VerifyMAC256Hex([]byte(value), []byte(c.secret), sig) {
		return "", ErrInvalidSignature
	}

	return value, nil
}

func (c *CookieUtil) Delete(w http.ResponseWriter, name string, opts ...Option) {
	if w == nil || c == nil {
		return
	}
	cookie := c.baseCookie(name, "", -1, opts...)
	cookie.Expires = time.Unix(0, 0)
	http.SetCookie(w, cookie)
}
