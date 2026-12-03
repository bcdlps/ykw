package router

import (
	"fmt"
	"net/http"

	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/transport/http/middleware"
	"bcdlps/ykw/internal/wire"
)

func New(app *wire.App) (http.Handler, error) {
	cfg := conf.Get()

	mux := http.NewServeMux()
	authMW := middleware.Auth(app.HMACManager)

	mux.HandleFunc("GET /{$}", app.Health.Welcome)
	mux.HandleFunc("GET /healthz", app.Health.Healthz)

	mux.Handle("/api/users/", newUserRouter(app, authMW))

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintln(w, "not found")
	})

	corsMW, err := middleware.CORS(cfg.CORS)
	if err != nil {
		return nil, fmt.Errorf("init cors middleware: %w", err)
	}

	h := middleware.MaxBodySize(cfg.HTTP.MaxBodyBytes)(mux)
	h = middleware.Recover()(h)
	h = middleware.Logger()(h)
	h = middleware.RequestID()(h)
	return corsMW(h), nil
}

func newUserRouter(app *wire.App, authMW func(http.Handler) http.Handler) http.Handler {
	m := http.NewServeMux()

	m.HandleFunc("POST /api/users/login", app.User.Login)
	m.Handle("POST /api/users/logout", authMW(http.HandlerFunc(app.User.Logout)))
	m.Handle("GET /api/users/profile", authMW(http.HandlerFunc(app.User.Profile)))

	return m
}
