package handler

import (
	"bcdlps/ykw/internal/transport/http/response"
	"net/http"
)

type healthData struct {
	Status string `json:"status"`
}

type HealthHandler struct{}

func NewHealthHandler() *HealthHandler {
	return &HealthHandler{}
}

func (h *HealthHandler) Welcome(w http.ResponseWriter, r *http.Request) {
	response.OKMsg(w, "hello, ykw")
}

func (h *HealthHandler) Healthz(w http.ResponseWriter, r *http.Request) {
	response.OKData(w, healthData{
		Status: "ok",
	})
}
