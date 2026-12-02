package middleware

import (
	"bcdlps/ykw/internal/conf"
	"errors"
	"net/http"
	"strconv"
	"strings"
)

func CORS(cfg conf.CORS) (func(http.Handler) http.Handler, error) {
	if len(cfg.AllowedOrigins) == 0 {
		return nil, errors.New("cors allowed origins cannot be empty")
	}

	allowAllOrigins := false
	exactOrigins := make(map[string]struct{}, len(cfg.AllowedOrigins))
	for _, o := range cfg.AllowedOrigins {
		trimmed := strings.TrimSpace(o)
		if trimmed == "*" {
			allowAllOrigins = true
			continue
		}
		exactOrigins[trimmed] = struct{}{}
	}

	methodsHeader := joinNonEmpty(cfg.AllowedMethods)
	if methodsHeader == "" {
		return nil, errors.New("cors allowed methods cannot be empty")
	}

	headersHeader := joinNonEmpty(cfg.AllowedHeaders)
	exposedHeader := joinNonEmpty(cfg.ExposedHeaders)

	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			origin := strings.TrimSpace(r.Header.Get("Origin"))

			if origin != "" {
				if allowAllOrigins && !cfg.AllowCredentials {
					w.Header().Set("Access-Control-Allow-Origin", "*")
				} else if _, ok := exactOrigins[origin]; ok {
					w.Header().Set("Access-Control-Allow-Origin", origin)
					addVaryHeader(w.Header(), "Origin")
				}

				if cfg.AllowCredentials {
					w.Header().Set("Access-Control-Allow-Credentials", "true")
				}

				if exposedHeader != "" {
					w.Header().Set("Access-Control-Expose-Headers", exposedHeader)
				}
			}

			if r.Method == http.MethodOptions {
				if origin != "" {
					w.Header().Set("Access-Control-Allow-Methods", methodsHeader)

					reqHeaders := strings.TrimSpace(r.Header.Get("Access-Control-Request-Headers"))
					if reqHeaders != "" {
						w.Header().Set("Access-Control-Allow-Headers", reqHeaders)
						addVaryHeader(w.Header(), "Access-Control-Request-Headers")
					} else if headersHeader != "" {
						w.Header().Set("Access-Control-Allow-Headers", headersHeader)
					}

					if cfg.MaxAgeSeconds > 0 {
						w.Header().Set("Access-Control-Max-Age", strconv.Itoa(cfg.MaxAgeSeconds))
					}
				}

				w.WriteHeader(http.StatusNoContent)
				return
			}

			next.ServeHTTP(w, r)
		})
	}, nil
}

func joinNonEmpty(items []string) string {
	var out []string
	for _, item := range items {
		if s := strings.TrimSpace(item); s != "" {
			out = append(out, s)
		}
	}
	return strings.Join(out, ", ")
}

func addVaryHeader(h http.Header, key string) {
	for _, existing := range h.Values("Vary") {
		for _, part := range strings.Split(existing, ",") {
			if strings.EqualFold(strings.TrimSpace(part), key) {
				return
			}
		}
	}
	h.Add("Vary", key)
}
