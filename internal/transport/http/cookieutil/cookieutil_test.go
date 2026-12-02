package cookieutil

import (
	"bcdlps/ykw/internal/conf"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func mustNewTestUtil(t *testing.T, secret string) *CookieUtil {
	t.Helper()
	u, err := New(conf.Cookie{
		Domain:   "example.com",
		Path:     "/",
		SameSite: "lax",
		HttpOnly: true,
		Secure:   false,
		Secret:   secret,
	})
	if err != nil {
		t.Fatalf("new cookie util failed: %v", err)
	}
	return u
}

func extractSetCookie(t *testing.T, rec *httptest.ResponseRecorder) *http.Cookie {
	t.Helper()
	res := rec.Result()
	defer res.Body.Close()

	cookies := res.Cookies()
	if len(cookies) == 0 {
		t.Fatal("expected Set-Cookie header, got none")
	}
	return cookies[0]
}

func TestSetGetAndDelete(t *testing.T) {
	u := mustNewTestUtil(t, "test-secret")

	rec := httptest.NewRecorder()
	u.Set(rec, "session", "abc123", 3600, WithPath("/api"), WithHttpOnly(false))

	setCookie := extractSetCookie(t, rec)
	if setCookie.Name != "session" {
		t.Fatalf("expected name session, got %q", setCookie.Name)
	}
	if setCookie.Value != "abc123" {
		t.Fatalf("expected value abc123, got %q", setCookie.Value)
	}
	if setCookie.Path != "/api" {
		t.Fatalf("expected path /api, got %q", setCookie.Path)
	}
	if setCookie.Domain != "example.com" {
		t.Fatalf("expected domain example.com, got %q", setCookie.Domain)
	}
	if setCookie.MaxAge != 3600 {
		t.Fatalf("expected MaxAge 3600, got %d", setCookie.MaxAge)
	}
	if setCookie.HttpOnly {
		t.Fatal("expected HttpOnly false after option override")
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "session", Value: setCookie.Value})

	got, err := u.Get(req, "session")
	if err != nil {
		t.Fatalf("get cookie failed: %v", err)
	}
	if got != "abc123" {
		t.Fatalf("expected abc123, got %q", got)
	}

	delRec := httptest.NewRecorder()
	u.Delete(delRec, "session", WithPath("/api"))
	delCookie := extractSetCookie(t, delRec)
	if delCookie.MaxAge != -1 {
		t.Fatalf("expected MaxAge -1 on delete, got %d", delCookie.MaxAge)
	}
	if delCookie.Value != "" {
		t.Fatalf("expected empty value on delete, got %q", delCookie.Value)
	}
	if delCookie.Expires.IsZero() {
		t.Fatal("expected non-zero Expires on delete")
	}
}

func TestSignedCookieFlow(t *testing.T) {
	u := mustNewTestUtil(t, "0123456789abcdef0123456789abcdef")

	rawValue := "user.42:token"
	rec := httptest.NewRecorder()
	if err := u.SetSigned(rec, "auth", rawValue, 600); err != nil {
		t.Fatalf("set signed cookie failed: %v", err)
	}

	setCookie := extractSetCookie(t, rec)
	if !strings.HasPrefix(setCookie.Value, rawValue+".") {
		t.Fatalf("unexpected signed cookie format: %q", setCookie.Value)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.AddCookie(&http.Cookie{Name: "auth", Value: setCookie.Value})

	got, err := u.GetSigned(req, "auth")
	if err != nil {
		t.Fatalf("get signed cookie failed: %v", err)
	}
	if got != rawValue {
		t.Fatalf("expected %q, got %q", rawValue, got)
	}
}

func TestSignedCookieErrors(t *testing.T) {
	u := mustNewTestUtil(t, "0123456789abcdef0123456789abcdef")

	t.Run("tampered signature", func(t *testing.T) {
		rec := httptest.NewRecorder()
		if err := u.SetSigned(rec, "auth", "payload", 600); err != nil {
			t.Fatalf("set signed cookie failed: %v", err)
		}
		signedVal := extractSetCookie(t, rec).Value
		parts := strings.Split(signedVal, ".")
		tampered := parts[0] + ".deadbeef"

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "auth", Value: tampered})

		_, err := u.GetSigned(req, "auth")
		if !errors.Is(err, ErrInvalidSignature) {
			t.Fatalf("expected ErrInvalidSignature, got %v", err)
		}
	})

	t.Run("malformed value", func(t *testing.T) {
		for _, bad := range []string{"nodot", ".sig", "payload."} {
			req := httptest.NewRequest(http.MethodGet, "/", nil)
			req.AddCookie(&http.Cookie{Name: "auth", Value: bad})

			_, err := u.GetSigned(req, "auth")
			if !errors.Is(err, ErrMalformedValue) {
				t.Fatalf("value %q: expected ErrMalformedValue, got %v", bad, err)
			}
		}
	})

	t.Run("missing secret", func(t *testing.T) {
		noSecretUtil := mustNewTestUtil(t, "")
		rec := httptest.NewRecorder()

		err := noSecretUtil.SetSigned(rec, "auth", "payload", 600)
		if !errors.Is(err, ErrMissingSecret) {
			t.Fatalf("expected ErrMissingSecret on set, got %v", err)
		}

		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.AddCookie(&http.Cookie{Name: "auth", Value: "payload.sig"})
		_, err = noSecretUtil.GetSigned(req, "auth")
		if !errors.Is(err, ErrMissingSecret) {
			t.Fatalf("expected ErrMissingSecret on get, got %v", err)
		}
	})
}


func TestDefaultPanicsWhenUninitialized(t *testing.T) {
	if defaultCookieUtil != nil {
		t.Skip("defaultCookieUtil already initialized in test process")
	}

	defer func() {
		if r := recover(); r == nil {
			t.Fatal("expected panic when Default() called before Init()")
		}
	}()

	_ = Default()
}
