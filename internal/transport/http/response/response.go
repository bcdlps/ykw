package response

import (
	"encoding/json"
	"net/http"
)

type Envelope struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
	Data    any    `json:"data,omitempty"`
}

func JSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func OK(w http.ResponseWriter, data any) {
	JSON(w, http.StatusOK, Envelope{
		Code:    0,
		Message: "ok",
		Data:    data,
	})
}

func OKMsg(w http.ResponseWriter, message string) {
	JSON(w, http.StatusOK, Envelope{
		Code:    0,
		Message: message,
	})
}

func Fail(w http.ResponseWriter, httpStatus, code int, message string) {
	JSON(w, httpStatus, Envelope{
		Code:    code,
		Message: message,
	})
}

func FailMsg(w http.ResponseWriter, httpStatus int, message string) {
	Fail(w, httpStatus, httpStatus, message)
}
