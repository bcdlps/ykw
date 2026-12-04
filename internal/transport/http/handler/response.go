package handler

type ListResp struct {
	Content any   `json:"content"`
	Count   int64 `json:"count"`
}
