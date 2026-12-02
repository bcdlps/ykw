package middleware

import (
	"bcdlps/ykw/internal/transport/http/response"
	"errors"
	"log/slog"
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

				attrs := []any{
					"method", r.Method,
					"path", r.URL.Path,
					"panic", rec,
					"stack", string(debug.Stack()),
				}
				if reqID := RequestIDFromContext(r.Context()); reqID != "" {
					attrs = append([]any{"req_id", reqID}, attrs...)
				}

				slog.Error("http panic recovered", attrs...)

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
