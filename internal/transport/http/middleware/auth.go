package middleware

import (
	"bcdlps/ykw/internal/consts"
	"bcdlps/ykw/internal/jwt"
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/internal/transport/http/cookieutil"
	"bcdlps/ykw/internal/transport/http/response"
	"bcdlps/ykw/pkg/util"
	"net/http"
)

func Auth(hmacSinger *jwt.HMACSinger, sessionSrv *service.SessionService) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			accessTokenCookie, err := cookieutil.Cookie().Get(r, consts.CookieAccessToken)
			if err != nil {
				response.Unauthorized(w, "access")
				return
			}

			claims, err := hmacSinger.Parse(accessTokenCookie, util.ClientIP(r), util.UserAgent(r))
			if err != nil {
				response.Unauthorized(w, err.Error())
				return
			}

			ctx := r.Context()
			ctx = WithAppID(ctx, claims.AppID)
			ctx = WithUserUUID(ctx, claims.Subject)
			ctx = WithSessionIdentity(ctx, claims.SessionID)

			sessionSrv.Touch(ctx, claims.SessionID[:])

			next.ServeHTTP(w, r.WithContext(ctx))
		})
	}
}
