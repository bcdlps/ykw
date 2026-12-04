package repository

func Paginate(total int64, page, perPage int32) (offset, limit int32) {
	if perPage <= 0 {
		perPage = 10
	}
	if page < 1 {
		page = 1
	}

	if total == 0 {
		return 0, perPage
	}

	perPage64 := int64(perPage)
	totalPages := (total + perPage64 - 1) / perPage64

	var page64 int64 = int64(page)
	if page64 > totalPages {
		page64 = totalPages
	}

	offset64 := (page64 - 1) * perPage64

	return int32(offset64), perPage
}
