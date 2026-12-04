package handler

import (
	"bcdlps/ykw/internal/enum"
	"bcdlps/ykw/internal/service"
	"bcdlps/ykw/internal/transport/http/response"
	"bcdlps/ykw/internal/transport/http/validate"
	"bcdlps/ykw/pkg/jsonutil"
	"net/http"
)

type AppHandler struct {
	srv *service.AppService
}

func NewAppHandler(srv *service.AppService) *AppHandler {
	return &AppHandler{srv: srv}
}

type AppListReq struct {
	Pagination
}

func (h *AppHandler) List(w http.ResponseWriter, r *http.Request) {
	var params AppListReq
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

func (h *AppHandler) Info(w http.ResponseWriter, r *http.Request) {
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

type AppCreateReq struct {
	ClientID     string       `json:"client_id" validate:"required,min=1,max=64"`
	Name         string       `json:"name" validate:"required,min=1,max=64"`
	Type         enum.AppType `json:"type" validate:"required,enum"`
	RedirectUris []string     `json:"redirect_uris" validate:"required"`
}

func (h *AppHandler) Create(w http.ResponseWriter, r *http.Request) {
	var params AppCreateReq
	if err := validate.BindJSON(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	rawURIs, err := jsonutil.StringSliceToJSONValue(params.RedirectUris)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	result, err := h.srv.Create(ctx, params.ClientID, params.Name, params.Type, rawURIs)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}
	response.OKData(w, result)
}

type AppUpdateReq struct {
	ClientID     string       `json:"client_id" validate:"required,min=1,max=64"`
	Name         string       `json:"name" validate:"required,min=1,max=64"`
	Type         enum.AppType `json:"type" validate:"required,enum"`
	RedirectUris []string     `json:"redirect_uris" validate:"required"`
}

func (h *AppHandler) Update(w http.ResponseWriter, r *http.Request) {
	var pathParams IDPathParams
	if err := validate.BindPath(r, &pathParams); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	var req AppUpdateReq
	if err := validate.BindJSON(r, &req); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	rawURIs, err := jsonutil.StringSliceToJSONValue(req.RedirectUris)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	err = h.srv.Update(ctx, pathParams.ID, req.ClientID, req.Name, req.Type, rawURIs)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OK(w)
}

type AppUpdateStatusReq struct {
	Status bool `json:"status"`
}

func (h *AppHandler) UpdateStatus(w http.ResponseWriter, r *http.Request) {
	var pathParams IDPathParams
	if err := validate.BindPath(r, &pathParams); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	var req AppUpdateStatusReq
	if err := validate.BindJSON(r, &req); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	err := h.srv.UpdateStatus(ctx, pathParams.ID, req.Status)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OK(w)
}

func (h *AppHandler) UpdateSecret(w http.ResponseWriter, r *http.Request) {
	var params IDPathParams
	if err := validate.BindPath(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	result, err := h.srv.UpdateSecret(ctx, params.ID)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OKData(w, result)
}

func (h *AppHandler) Delete(w http.ResponseWriter, r *http.Request) {
	var params IDPathParams
	if err := validate.BindPath(r, &params); err != nil {
		response.Fail(w, http.StatusBadRequest, "params invalid")
		return
	}

	ctx := r.Context()
	err := h.srv.Delete(ctx, params.ID)
	if err != nil {
		response.Fail(w, http.StatusBadRequest, err.Error())
		return
	}

	response.OK(w)
}
