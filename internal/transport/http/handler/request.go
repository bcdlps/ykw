package handler

import (
	"bcdlps/ykw/pkg/util"
	"net/http"
)

type requestMeta struct {
	IP        string `json:"-"`
	UserAgent string `json:"-"`
}

func getRequestMeta(r *http.Request) requestMeta {
	return requestMeta{
		IP:        util.ClientIP(r),
		UserAgent: util.UserAgent(r),
	}
}
