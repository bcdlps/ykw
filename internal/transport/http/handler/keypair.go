package handler

import "bcdlps/ykw/internal/service"

type KeypairHandler struct {
	srv *service.KeypairService
}

func NewKeypairHandler(srv *service.KeypairService) *KeypairHandler {
	return &KeypairHandler{srv: srv}
}
