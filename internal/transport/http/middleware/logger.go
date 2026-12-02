package middleware

import (
	"log/slog"
	"net/http"
	"time"
)

func Logger() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := newStatusResponseWriter(w)

			next.ServeHTTP(rw, r)

			attrs := []any{
				"method", r.Method,
				"path", r.URL.Path,
				"status", rw.status,
				"duration", time.Since(start),
			}
			if reqID := RequestIDFromContext(r.Context()); reqID != "" {
				attrs = append([]any{"req_id", reqID}, attrs...)
			}

			slog.Info("http request", attrs...)
		})
	}
}
