package middleware

import (
	"log"
	"net/http"
	"time"
)

func Logger() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			start := time.Now()
			rw := newStatusResponseWriter(w)

			next.ServeHTTP(rw, r)

			reqID := RequestIDFromContext(r.Context())
			if reqID != "" {
				log.Printf("[HTTP] req_id=%s %s %s -> %d (%s)", reqID, r.Method, r.URL.Path, rw.status, time.Since(start))
				return
			}
			log.Printf("[HTTP] %s %s -> %d (%s)", r.Method, r.URL.Path, rw.status, time.Since(start))
		})
	}
}
