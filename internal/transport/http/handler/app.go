package handler

import "bcdlps/ykw/internal/service"

type AppHandler struct {
	srv *service.AppService
}

func NewAppHandler(srv *service.AppService) *AppHandler {
	return &AppHandler{srv: srv}
}
