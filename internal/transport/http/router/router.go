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
	authMW := middleware.Auth(app.HMACManager, app.SessionService)
	withAuth := func(h http.HandlerFunc) http.Handler {
		return authMW(h)
	}

	mux.HandleFunc("GET /{$}", app.Health.Welcome)
	mux.HandleFunc("GET /healthz", app.Health.Healthz)

	// User routes
	mux.HandleFunc("POST /api/users/login", app.User.Login)
	mux.Handle("POST /api/users/logout", withAuth(app.User.Logout))
	mux.Handle("GET /api/users/profile", withAuth(app.User.Profile))

	// App routes
	mux.Handle("GET /api/apps", withAuth(app.App.List))
	mux.Handle("POST /api/apps", withAuth(app.App.Create))
	mux.Handle("GET /api/apps/{id}", withAuth(app.App.Info))
	mux.Handle("PUT /api/apps/{id}", withAuth(app.App.Update))
	mux.Handle("PUT /api/apps/{id}/status", withAuth(app.App.UpdateStatus))
	mux.Handle("PUT /api/apps/{id}/secret", withAuth(app.App.UpdateSecret))
	mux.Handle("DELETE /api/apps/{id}", withAuth(app.App.Delete))

	// Keypair routes
	mux.Handle("GET /api/keypairs", withAuth(app.Keypair.List))
	mux.Handle("POST /api/keypairs", withAuth(app.Keypair.Create))
	mux.Handle("PUT /api/keypairs/{id}/retire", withAuth(app.Keypair.Retire))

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
