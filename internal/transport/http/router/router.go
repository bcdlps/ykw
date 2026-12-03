package router

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/transport/http/middleware"
	"bcdlps/ykw/internal/wire"
	"fmt"
	"net/http"
)

func New(app *wire.App) (http.Handler, error) {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", app.Health.Welcome)
	mux.HandleFunc("GET /healthz", app.Health.Healthz)

	mux.HandleFunc("POST /api/users/login", app.User.Login)

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintln(w, "not found")
	})

	cfg := conf.Get()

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
