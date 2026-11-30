package bootstrap

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/transport/http"
	"context"
	"fmt"
	"log"
	"sync"
	"time"
)

var (
	httpServer  *http.Server
	releaseOnce sync.Once
)

func Setup() {
	if err := conf.Load(); err != nil {
		log.Fatalf("load config failed: %v", err)
	}

	srv, err := http.New()
	if err != nil {
		log.Fatalf("init http server failed: %v", err)
	}
	httpServer = srv

	go func() {
		log.Printf("http server starting on %s", conf.Get().HTTP.Addr)
		if err := httpServer.Start(); err != nil {
			log.Fatalf("http server stopped with error: %v", err)
		}
	}()
}

func Release() {
	releaseOnce.Do(func() {
		if httpServer == nil {
			return
		}

		shutdownTimeout := conf.Get().HTTP.ShutdownTimeout
		if shutdownTimeout <= 0 {
			shutdownTimeout = 10 * time.Second
		}

		ctx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()

		if err := httpServer.Shutdown(ctx); err != nil {
			log.Printf("http server shutdown error: %v", err)
			return
		}
		fmt.Println("bye, ykw")
	})
}
