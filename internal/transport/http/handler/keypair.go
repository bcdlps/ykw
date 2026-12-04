package handler

import (
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/internal/transport/http/response"
	"bcdlps/ykw/internal/transport/http/validate"
	"net/http"
)

type KeypairHandler struct {
	srv *service.KeypairService
}

func NewKeypairHandler(srv *service.KeypairService) *KeypairHandler {
	return &KeypairHandler{srv: srv}
}

type KeypairListReq struct {
	Pagination
}

func (h *KeypairHandler) List(w http.ResponseWriter, r *http.Request) {
	var params KeypairListReq
	if err := validate.BindQuery(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	list, count, err := h.srv.List(ctx, params.Page, params.PerPage)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OKData(w, ListResp{
		Content: list,
		Count:   count,
	})
}

func (h *KeypairHandler) Info(w http.ResponseWriter, r *http.Request) {
	var params IDPathParams
	if err := validate.BindPath(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	info, err := h.srv.Info(ctx, params.ID)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OKData(w, info)
}

type KeypairCreateReq struct {
	AppID     int64                 `json:"app_id" validate:"required"`
	Algorithm enum.KeypairAlgorithm `json:"algorithm" validate:"required,enum"`
}

func (h *KeypairHandler) Create(w http.ResponseWriter, r *http.Request) {
	var params KeypairCreateReq
	if err := validate.BindJSON(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	err := h.srv.Create(ctx, params.AppID, params.Algorithm)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}
	response.OK(w)
}

func (h *KeypairHandler) Retire(w http.ResponseWriter, r *http.Request) {
	var params IDPathParams
	if err := validate.BindPath(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	err := h.srv.Retire(ctx, params.ID)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OK(w)
}
