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

type Pagination struct {
	Page    int32 `query:"page" validate:"required,min=1"`
	PerPage int32 `query:"per_page" validate:"required,oneof=10|20|50"`
}

type IDPathParams struct {
	ID int64 `path:"id" validate:"required,min=1"`
}
