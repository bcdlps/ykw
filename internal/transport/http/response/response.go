package response

import (
	"bytes"
	"encoding/json/v2"
	"log/slog"
	"net/http"
	"strings"
	"sync"

	"bcdlps/ykw/internal/transport/http/response/code"
	"bcdlps/ykw/pkg/jsonutil"
)

var (
	jsonMarshalOpts = jsonutil.MarshalOptions()
	bufPool         = sync.Pool{
		New: func() any {
			return new(bytes.Buffer)
		},
	}
)

type Envelope struct {
	Status  bool      `json:"status"`
	Code    code.Code `json:"code"`
	Message string    `json:"message"`
	Data    any       `json:"data,omitzero"`
}

func JSON(w http.ResponseWriter, status int, payload any) {
	if w == nil {
		return
	}

	buf := bufPool.Get().(*bytes.Buffer)
	buf.Reset()
	defer bufPool.Put(buf)

	if err := json.MarshalWrite(buf, payload, jsonMarshalOpts); err != nil {
		slog.Error("marshal json response failed", "status", status, "err", err)
		http.Error(w, http.StatusText(http.StatusInternalServerError), http.StatusInternalServerError)
		return
	}

	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)

	if _, err := buf.WriteTo(w); err != nil {
		slog.Error("write json response failed", "status", status, "err", err)
	}
}

func OK(w http.ResponseWriter) {
	JSON(w, http.StatusOK, Envelope{
		Status:  true,
		Code:    code.CodeOK,
		Message: "ok",
	})
}

func OKData(w http.ResponseWriter, data any) {
	JSON(w, http.StatusOK, Envelope{
		Status:  true,
		Code:    code.CodeOK,
		Message: "ok",
		Data:    data,
	})
}

func OKMsg(w http.ResponseWriter, message string) {
	if strings.TrimSpace(message) == "" {
		message = "ok"
	}

	JSON(w, http.StatusOK, Envelope{
		Status:  true,
		Code:    code.CodeOK,
		Message: message,
	})
}

func OKMsgData(w http.ResponseWriter, message string, data any) {
	if strings.TrimSpace(message) == "" {
		message = "ok"
	}

	JSON(w, http.StatusOK, Envelope{
		Status:  true,
		Code:    code.CodeOK,
		Message: message,
		Data:    data,
	})
}

func Fail(w http.ResponseWriter, httpStatus int, message string) {
	FailWithCode(w, httpStatus, code.CodeFail, message)
}

func FailWithCode(w http.ResponseWriter, httpStatus int, c code.Code, message string) {
	if strings.TrimSpace(message) == "" {
		if httpStatus >= http.StatusInternalServerError {
			message = "internal server error"
		} else {
			message = "request failed"
		}
	}

	if httpStatus >= http.StatusInternalServerError {
		slog.Error("http error response", "status", httpStatus, "code", c, "message", message)
	}

	JSON(w, httpStatus, Envelope{
		Status:  false,
		Code:    c,
		Message: message,
	})
}

func BadRequest(w http.ResponseWriter, message string) {
	Fail(w, http.StatusBadRequest, message)
}

func Unauthorized(w http.ResponseWriter, message string) {
	Fail(w, http.StatusUnauthorized, message)
}

func Forbidden(w http.ResponseWriter, message string) {
	Fail(w, http.StatusForbidden, message)
}

func NotFound(w http.ResponseWriter, message string) {
	Fail(w, http.StatusNotFound, message)
}

func Conflict(w http.ResponseWriter, message string) {
	Fail(w, http.StatusConflict, message)
}

func TooManyRequests(w http.ResponseWriter, message string) {
	Fail(w, http.StatusTooManyRequests, message)
}

func InternalServerError(w http.ResponseWriter, message string) {
	Fail(w, http.StatusInternalServerError, message)
}
