package handler

import (
	"bcdlps/ykw/internal/conf"
	"bcdlps/ykw/internal/consts"
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/internal/transport/http/cookieutil"
	"bcdlps/ykw/internal/transport/http/middleware"
	"bcdlps/ykw/internal/transport/http/response"
	"bcdlps/ykw/internal/transport/http/validate"
	"net/http"

	"github.com/google/uuid"
)

type UserHandler struct {
	srv *service.UserService
}

func NewUserHandler(srv *service.UserService) *UserHandler {
	return &UserHandler{srv: srv}
}

type LoginReq struct {
	Username string `json:"username" validate:"required,min=1,max=32"`
	Password string `json:"password" validate:"required,min=6,max=18"`
	requestMeta
}

func (h *UserHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginReq
	if err := validate.BindJSON(r, &req); err != nil {
		response.Fail(w, http.StatusBadRequest, "param invalid")
		return
	}

	ctx := r.Context()
	req.requestMeta = getRequestMeta(r)
	result, err := h.srv.Login(
		ctx,
		req.Username,
		req.Password, 0,
		req.requestMeta.IP,
		req.requestMeta.UserAgent,
	)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	jwtCfg := conf.Get().JWT
	cookie := cookieutil.Cookie()
	cookie.Set(
		w,
		consts.CookieAccessToken,
		result.AccessToken,
		int(jwtCfg.AccessTokenTTL.Seconds()),
	)
	cookie.Set(
		w,
		consts.CookieRefreshToken,
		result.RefreshToken,
		int(jwtCfg.RefreshTokenTTL.Seconds()),
	)

	response.OKData(w, result)
}

func (h *UserHandler) Logout(w http.ResponseWriter, r *http.Request) {
	cookie := cookieutil.Cookie()
	cookie.Delete(w, consts.CookieAccessToken)
	cookie.Delete(w, consts.CookieRefreshToken)
	response.OK(w)
}

func (h *UserHandler) Profile(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	appID, _ := middleware.AppIDFromContext(ctx)
	sessionID, _ := middleware.SessionIdentityFromContext(ctx)
	userUUID, _ := middleware.UserUUIDFromContext(ctx)

	response.OKData(w, struct {
		AppID           int64     `json:"app_id"`
		SessionIdentity uuid.UUID `json:"session_identity"`
		UserUUID        uuid.UUID `json:"user_uuid"`
	}{
		AppID:           appID,
		SessionIdentity: sessionID,
		UserUUID:        userUUID,
	})
}
