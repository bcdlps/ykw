package middleware

import (
	"bcdlps/ykw/internal/transport/http/response"
	"errors"
	"log"
	"net/http"
	"runtime/debug"
)

func Recover() func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			rw := newStatusResponseWriter(w)

			defer func() {
				rec := recover()
				if rec == nil {
					return
				}

				if err, ok := rec.(error); ok && errors.Is(err, http.ErrAbortHandler) {
					panic(rec)
				}

				reqID := RequestIDFromContext(r.Context())
				if reqID != "" {
					log.Printf("[PANIC] req_id=%s %s %s: %v\n%s", reqID, r.Method, r.URL.Path, rec, debug.Stack())
				} else {
					log.Printf("[PANIC] %s %s: %v\n%s", r.Method, r.URL.Path, rec, debug.Stack())
				}

				if !rw.wroteHeader {
					response.Fail(
						rw,
						http.StatusInternalServerError,
						"internal server error",
					)
				}
			}()

			next.ServeHTTP(rw, r)
		})
	}
}
