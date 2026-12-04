package validate

import (
	"fmt"
	"strings"
)

type FieldError struct {
	Field   string `json:"field"`
	Rule    string `json:"rule"`
	Message string `json:"message"`
}

func (e FieldError) String() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("%s failed on %s", e.Field, e.Rule)
}

type ValidationErrors []FieldError

func (v ValidationErrors) Error() string {
	if len(v) == 0 {
		return ""
	}
	parts := make([]string, 0, len(v))
	for _, item := range v {
		parts = append(parts, item.String())
	}
	return "validation failed: " + strings.Join(parts, "; ")
}

func (v ValidationErrors) AsMap() map[string][]string {
	result := make(map[string][]string, len(v))
	for _, item := range v {
		key := item.Field
		if key == "" {
			key = "_root"
		}
		result[key] = append(result[key], item.String())
	}
	return result
}
