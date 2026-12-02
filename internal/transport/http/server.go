package http

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/transport/http/router"
	"bcdlps/ykw/internal/wire"
	"context"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"time"

	"golang.org/x/net/netutil"
)

type Server struct {
	httpServer      *http.Server
	listener        net.Listener
	shutdownTimeout time.Duration
}

func New() (*Server, error) {
	cfg := conf.Get().HTTP
	app := wire.InitApp()
	engine, err := router.New(app)
	if err != nil {
		return nil, fmt.Errorf("build router: %w", err)
	}

	ln, err := net.Listen("tcp", cfg.Addr)
	if err != nil {
		return nil, fmt.Errorf("listen tcp %s: %w", cfg.Addr, err)
	}

	if cfg.MaxConnections > 0 {
		ln = netutil.LimitListener(ln, cfg.MaxConnections)
		slog.Info("http connection limit enabled", "max_connections", cfg.MaxConnections)
	}

	srv := &http.Server{
		Handler:           engine,
		ReadTimeout:       cfg.ReadTimeout,
		ReadHeaderTimeout: cfg.ReadHeaderTimeout,
		WriteTimeout:      cfg.WriteTimeout,
		IdleTimeout:       cfg.IdleTimeout,
		MaxHeaderBytes:    cfg.MaxHeaderBytes,
	}

	return &Server{
		httpServer:      srv,
		listener:        ln,
		shutdownTimeout: cfg.ShutdownTimeout,
	}, nil
}

func (s *Server) Start() error {
	slog.Info("http server serving", "addr", s.listener.Addr().String())
	if err := s.httpServer.Serve(s.listener); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func (s *Server) Shutdown(ctx context.Context) error {
	slog.Info("http server shutting down", "timeout", s.shutdownTimeout)

	shutdownCtx, cancel := context.WithTimeout(ctx, s.shutdownTimeout)
	defer cancel()

	if err := s.httpServer.Shutdown(shutdownCtx); err != nil {
		return err
	}

	slog.Info("http server stopped")
	return nil
}
