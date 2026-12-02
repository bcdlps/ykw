package handler

import "bcdlps/ykw/internal/service"

type SessionHandler struct {
	srv *service.SessionService
}

func NewSessionHandler(srv *service.SessionService) *SessionHandler {
	return &SessionHandler{srv: srv}
}
