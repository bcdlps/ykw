package router

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/transport/http/middleware"
	"bcdlps/ykw/internal/wire"
	"fmt"
	"net/http"
)

func New(app *wire.App) http.Handler {
	mux := http.NewServeMux()

	mux.HandleFunc("GET /{$}", app.Health.Welcome)
	mux.HandleFunc("GET /healthz", app.Health.Healthz)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintln(w, "not found")
	})

	cfg := conf.Get().HTTP
	h := middleware.MaxBodySize(cfg.MaxBodyBytes)(mux)
	h = middleware.Recover()(h)
	h = middleware.Logger()(h)
	return middleware.RequestID()(h)
}
