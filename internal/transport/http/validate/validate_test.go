package validate

import (
	"bcdlps/ykw/internal/enum"
	"bytes"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

type testAppRequest struct {
	Name    string       `json:"name" form:"name" validate:"required,min=2,max=64"`
	AppType enum.AppType `json:"app_type" form:"app_type" validate:"required,enum"`
}

type testPathIDRequest struct {
	ID string `path:"id" validate:"required,uuid"`
}

type testListAppsQuery struct {
	AppType enum.AppType `query:"app_type" validate:"enum"`
	Page    int          `query:"page" validate:"min=1"`
}

type testUUIDStruct struct {
	RequiredID string  `json:"required_id" validate:"required,uuid"`
	OptionalID *string `json:"optional_id" validate:"uuid"`
}

type testNestedItem struct {
	Code string `json:"code" validate:"required,oneof=READ|WRITE|ADMIN"`
}

type testNestedMeta struct {
	Score float64 `json:"score" validate:"min=0,max=100"`
}

type testNestedRequest struct {
	Title string           `json:"title" validate:"required,min=2"`
	Meta  *testNestedMeta  `json:"meta"`
	Items []testNestedItem `json:"items"`
}

type Pagination struct {
	Page    int32 `query:"page" form:"page" json:"page" validate:"required,min=1"`
	PerPage int32 `query:"per_page" form:"per_page" json:"per_page" validate:"required,oneof=10|20|50"`
}

type testNestedPaginationRequest struct {
	Keyword    string      `query:"keyword" form:"keyword" json:"keyword"`
	Pagination *Pagination `query:"pagination" form:"pagination" json:"pagination" validate:"required"`
}

type invalidEnumType int

func TestEnumRule(t *testing.T) {
	tests := []struct {
		name    string
		payload testAppRequest
		wantErr bool
		errSub  string
	}{
		{
			name: "valid enum value",
			payload: testAppRequest{
				Name:    "demo-app",
				AppType: enum.AppTypePublic,
			},
			wantErr: false,
		},
		{
			name: "zero enum value fails required",
			payload: testAppRequest{
				Name:    "demo-app",
				AppType: 0,
			},
			wantErr: true,
			errSub:  "app_type is required",
		},
		{
			name: "out-of-range enum value fails enum rule",
			payload: testAppRequest{
				Name:    "demo-app",
				AppType: enum.AppType(99),
			},
			wantErr: true,
			errSub:  "app_type is not a valid enum value",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Struct(&tc.payload, SourceJSON)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSub)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestEnumRuleWithoutValidMethod(t *testing.T) {
	type badTypeStruct struct {
		Kind invalidEnumType `json:"kind" validate:"enum"`
	}

	err := Struct(&badTypeStruct{Kind: 1}, SourceJSON)
	if err == nil {
		t.Fatal("expected error when type does not implement Valid() bool, got nil")
	}
	if !strings.Contains(err.Error(), "does not implement Valid() bool") {
		t.Fatalf("unexpected error message: %v", err)
	}
}

func TestUUIDRule(t *testing.T) {
	validOpt := "550e8400-e29b-41d4-a716-446655440000"
	invalidOpt := "not-a-uuid"

	tests := []struct {
		name    string
		payload testUUIDStruct
		wantErr bool
		errSub  string
	}{
		{
			name: "valid required and optional UUIDs",
			payload: testUUIDStruct{
				RequiredID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
				OptionalID: &validOpt,
			},
			wantErr: false,
		},
		{
			name: "nil optional UUID passes",
			payload: testUUIDStruct{
				RequiredID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
				OptionalID: nil,
			},
			wantErr: false,
		},
		{
			name: "missing required UUID fails",
			payload: testUUIDStruct{
				RequiredID: "",
			},
			wantErr: true,
			errSub:  "required_id is required",
		},
		{
			name: "invalid required UUID format fails",
			payload: testUUIDStruct{
				RequiredID: "12345",
			},
			wantErr: true,
			errSub:  "required_id must be a valid uuid",
		},
		{
			name: "invalid optional UUID format fails",
			payload: testUUIDStruct{
				RequiredID: "6ba7b810-9dad-11d1-80b4-00c04fd430c8",
				OptionalID: &invalidOpt,
			},
			wantErr: true,
			errSub:  "optional_id must be a valid uuid",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			err := Struct(&tc.payload, SourceJSON)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSub)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}

func TestStructuredValidationErrorsAndNestedFields(t *testing.T) {
	req := httptest.NewRequest(http.MethodPost, "/nested", bytes.NewBufferString(`{
		"title": "a",
		"meta": {"score": 150},
		"items": [
			{"code": "READ"},
			{"code": "INVALID"}
		]
	}`))

	var dst testNestedRequest
	err := BindJSON(req, &dst)
	if err == nil {
		t.Fatal("expected validation errors, got nil")
	}

	var valErrs ValidationErrors
	if !errors.As(err, &valErrs) {
		t.Fatalf("expected ValidationErrors via errors.As, got %T (%v)", err, err)
	}

	errMap := valErrs.AsMap()
	if len(errMap["title"]) == 0 {
		t.Fatalf("expected error on field title, got map %+v", errMap)
	}
	if len(errMap["meta.score"]) == 0 {
		t.Fatalf("expected error on nested field meta.score, got map %+v", errMap)
	}
	if len(errMap["items[1].code"]) == 0 {
		t.Fatalf("expected error on slice item items[1].code, got map %+v", errMap)
	}
	if len(errMap["items[0].code"]) != 0 {
		t.Fatalf("did not expect error on valid item items[0].code, got %+v", errMap["items[0].code"])
	}
}

func TestUnknownRuleReturnsError(t *testing.T) {
	type badRuleStruct struct {
		Name string `json:"name" validate:"nonexistent_rule"`
	}

	err := Struct(&badRuleStruct{Name: "abc"}, SourceJSON)
	if err == nil {
		t.Fatal("expected error for unknown validation rule, got nil")
	}
	if !strings.Contains(err.Error(), "unknown validation rule") {
		t.Fatalf("unexpected error: %v", err)
	}
}

func TestBindFormWithTextUnmarshaler(t *testing.T) {
	tests := []struct {
		name        string
		formValues  url.Values
		wantAppType enum.AppType
		wantErr     bool
		errSub      string
	}{
		{
			name: "valid form with text enum",
			formValues: url.Values{
				"name":     {"web-client"},
				"app_type": {"confidential"},
			},
			wantAppType: enum.AppTypeConfidential,
			wantErr:     false,
		},
		{
			name: "invalid form enum string fails UnmarshalText",
			formValues: url.Values{
				"name":     {"web-client"},
				"app_type": {"internal"},
			},
			wantErr: true,
			errSub:  "invalid app_type",
		},
		{
			name: "missing required form enum fails validation",
			formValues: url.Values{
				"name": {"web-client"},
			},
			wantErr: true,
			errSub:  "app_type is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			body := strings.NewReader(tc.formValues.Encode())
			req := httptest.NewRequest(http.MethodPost, "/apps", body)
			req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

			var dst testAppRequest
			err := BindForm(req, &dst)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSub)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if dst.AppType != tc.wantAppType {
				t.Fatalf("got app_type %v, want %v", dst.AppType, tc.wantAppType)
			}
		})
	}
}

func TestBindJSON(t *testing.T) {
	tests := []struct {
		name        string
		rawJSON     string
		wantAppType enum.AppType
		wantErr     bool
		errSub      string
	}{
		{
			name:        "valid JSON payload",
			rawJSON:     `{"name":"mobile-sdk","app_type":"public"}`,
			wantAppType: enum.AppTypePublic,
			wantErr:     false,
		},
		{
			name:    "unknown enum string fails JSON unmarshal",
			rawJSON: `{"name":"mobile-sdk","app_type":"secret"}`,
			wantErr: true,
			errSub:  "invalid JSON payload",
		},
		{
			name:    "missing required enum field fails validation",
			rawJSON: `{"name":"mobile-sdk"}`,
			wantErr: true,
			errSub:  "app_type is required",
		},
		{
			name:    "malformed JSON syntax fails",
			rawJSON: `{"name":`,
			wantErr: true,
			errSub:  "invalid JSON payload",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPost, "/apps", bytes.NewBufferString(tc.rawJSON))
			req.Header.Set("Content-Type", "application/json")

			var dst testAppRequest
			err := BindJSON(req, &dst)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSub)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if dst.AppType != tc.wantAppType {
				t.Fatalf("got app_type %v, want %v", dst.AppType, tc.wantAppType)
			}
		})
	}
}

func TestBindQuery(t *testing.T) {
	tests := []struct {
		name        string
		target      string
		wantAppType enum.AppType
		wantPage    int
		wantErr     bool
		errSub      string
	}{
		{
			name:        "valid query params",
			target:      "/apps?app_type=public&page=2",
			wantAppType: enum.AppTypePublic,
			wantPage:    2,
			wantErr:     false,
		},
		{
			name:    "invalid enum in query fails",
			target:  "/apps?app_type=bad_type&page=1",
			wantErr: true,
			errSub:  "invalid app_type",
		},
		{
			name:    "page below min fails validation",
			target:  "/apps?app_type=public&page=0",
			wantErr: true,
			errSub:  "page must be at least 1",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodGet, tc.target, nil)

			var dst testListAppsQuery
			err := BindQuery(req, &dst)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSub)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if dst.AppType != tc.wantAppType || dst.Page != tc.wantPage {
				t.Fatalf("got %+v, want app_type=%v page=%d", dst, tc.wantAppType, tc.wantPage)
			}
		})
	}
}

func TestBindPathAndBodyTwoSteps(t *testing.T) {
	validID := "550e8400-e29b-41d4-a716-446655440000"

	tests := []struct {
		name    string
		pathID  string
		rawJSON string
		wantErr bool
		errSub  string
	}{
		{
			name:    "valid path ID and JSON body",
			pathID:  validID,
			rawJSON: `{"name":"updated-app","app_type":"confidential"}`,
			wantErr: false,
		},
		{
			name:    "invalid path UUID fails on BindPath",
			pathID:  "not-a-uuid",
			rawJSON: `{"name":"updated-app","app_type":"confidential"}`,
			wantErr: true,
			errSub:  "id must be a valid uuid",
		},
		{
			name:    "missing path ID fails required on BindPath",
			pathID:  "",
			rawJSON: `{"name":"updated-app","app_type":"confidential"}`,
			wantErr: true,
			errSub:  "id is required",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(http.MethodPut, "/apps/"+tc.pathID, bytes.NewBufferString(tc.rawJSON))
			req.Header.Set("Content-Type", "application/json")
			if tc.pathID != "" {
				req.SetPathValue("id", tc.pathID)
			}

			var pathReq testPathIDRequest
			if err := BindPath(req, &pathReq); err != nil {
				if !tc.wantErr {
					t.Fatalf("unexpected BindPath error: %v", err)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}

			var bodyReq testAppRequest
			err := BindJSON(req, &bodyReq)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("expected error containing %q, got nil", tc.errSub)
				}
				if !strings.Contains(err.Error(), tc.errSub) {
					t.Fatalf("expected error %q to contain %q", err.Error(), tc.errSub)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected BindJSON error: %v", err)
			}
			if pathReq.ID != tc.pathID {
				t.Fatalf("got ID %q, want %q", pathReq.ID, tc.pathID)
			}
			if bodyReq.Name != "updated-app" {
				t.Fatalf("got Name %q, want %q", bodyReq.Name, "updated-app")
			}
		})
	}
}

func TestNestedPaginationBindAndValidate(t *testing.T) {
	t.Run("BindQuery valid nested pagination", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/items?keyword=go&page=2&per_page=20", nil)

		var dst testNestedPaginationRequest
		if err := BindQuery(req, &dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dst.Keyword != "go" {
			t.Fatalf("got keyword %q, want %q", dst.Keyword, "go")
		}
		if dst.Pagination == nil || dst.Pagination.Page != 2 || dst.Pagination.PerPage != 20 {
			t.Fatalf("unexpected pagination: %+v", dst.Pagination)
		}
	})

	t.Run("BindQuery invalid per_page not in oneof", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/items?page=1&per_page=30", nil)

		var dst testNestedPaginationRequest
		err := BindQuery(req, &dst)
		if err == nil {
			t.Fatal("expected validation error for per_page=30, got nil")
		}
		if !strings.Contains(err.Error(), "per_page must be one of [10, 20, 50]") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("BindQuery page below min fails", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodGet, "/items?page=0&per_page=10", nil)

		var dst testNestedPaginationRequest
		err := BindQuery(req, &dst)
		if err == nil {
			t.Fatal("expected validation error for page=0, got nil")
		}
		if !strings.Contains(err.Error(), "page must be at least 1") {
			t.Fatalf("unexpected error: %v", err)
		}
	})

	t.Run("BindForm nested pagination with dotted keys", func(t *testing.T) {
		form := url.Values{
			"keyword":             {"auth"},
			"pagination.page":     {"3"},
			"pagination.per_page": {"50"},
		}
		req := httptest.NewRequest(http.MethodPost, "/items", strings.NewReader(form.Encode()))
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

		var dst testNestedPaginationRequest
		if err := BindForm(req, &dst); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if dst.Pagination == nil || dst.Pagination.Page != 3 || dst.Pagination.PerPage != 50 {
			t.Fatalf("unexpected pagination: %+v", dst.Pagination)
		}
	})

	t.Run("BindJSON nested pagination fails when missing required fields", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/items", bytes.NewBufferString(`{
			"keyword": "billing",
			"pagination": {"page": 1, "per_page": 15}
		}`))
		req.Header.Set("Content-Type", "application/json")

		var dst testNestedPaginationRequest
		err := BindJSON(req, &dst)
		if err == nil {
			t.Fatal("expected error for invalid per_page in JSON, got nil")
		}

		var valErrs ValidationErrors
		if !errors.As(err, &valErrs) {
			t.Fatalf("expected ValidationErrors, got %T (%v)", err, err)
		}
		errMap := valErrs.AsMap()
		if len(errMap["pagination.per_page"]) == 0 {
			t.Fatalf("expected error on pagination.per_page, got map %+v", errMap)
		}
	})
}
