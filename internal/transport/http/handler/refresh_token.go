package handler

import "bcdlps/ykw/internal/service"

type RefreshTokenHandler struct {
	srv *service.RefreshTokenService
}

func NewRefreshTokenHandler(srv *service.RefreshTokenService) *RefreshTokenHandler {
	return &RefreshTokenHandler{srv: srv}
}
