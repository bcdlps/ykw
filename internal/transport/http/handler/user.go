package handler

import (
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/internal/transport/http/response"
	"bcdlps/ykw/internal/transport/http/validate"
	"net/http"
)

type UserHandler struct {
	srv *service.UserService
}

func NewUserHandler(srv *service.UserService) *UserHandler {
	return &UserHandler{srv: srv}
}

type LoginReq struct {
	Username    string      `json:"username" binding:"required,min=1,max=32"`
	Password    string      `json:"password" binding:"required,min=6,max=18"`
	RequestMeta RequestMeta `json:"-"`
}

func (h *UserHandler) Login(w http.ResponseWriter, r *http.Request) {
	var req LoginReq
	if err := validate.BindAndValidateJSON(r, &req); err != nil {
		response.Fail(w, http.StatusBadRequest, "param invalid")
		return
	}

	ctx := r.Context()
	result, err := h.srv.Login(
		ctx,
		req.Username,
		req.Password, 0,
		req.RequestMeta.IP,
		req.RequestMeta.UserAgent,
	)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OK(w, result)
}
