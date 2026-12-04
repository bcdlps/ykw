package validate

import (
	"bcdlps/ykw/pkg/jsonutil"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"reflect"
	"strings"
)

func ensureStructPtr(dst any) (reflect.Value, error) {
	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return reflect.Value{}, fmt.Errorf("dst must be a non-nil struct pointer")
	}
	return rv.Elem(), nil
}

func BindForm(r *http.Request, dst any) error {
	if r == nil {
		return fmt.Errorf("request is required")
	}
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("failed to parse form: %w", err)
	}

	sv, err := ensureStructPtr(dst)
	if err != nil {
		return err
	}

	st := sv.Type()
	for i := 0; i < st.NumField(); i++ {
		field := st.Field(i)
		fv := sv.Field(i)
		if !field.IsExported() || !fv.CanSet() {
			continue
		}

		name := resolveFieldName(field, SourceForm)
		if name == "" {
			continue
		}

		values, exists := r.Form[name]
		if !exists || len(values) == 0 {
			continue
		}

		raw := strings.TrimSpace(values[0])
		if err := setFieldFromString(fv, raw); err != nil {
			return fmt.Errorf("invalid %s: %w", name, err)
		}
	}

	return Struct(dst, SourceForm)
}

func BindJSON(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return fmt.Errorf("request body is required")
	}
	if _, err := ensureStructPtr(dst); err != nil {
		return err
	}
	if err := json.UnmarshalRead(r.Body, dst, jsonutil.UnmarshalOptions()); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	return Struct(dst, SourceJSON)
}

func BindQuery(r *http.Request, dst any) error {
	if r == nil || r.URL == nil {
		return fmt.Errorf("request is required")
	}

	sv, err := ensureStructPtr(dst)
	if err != nil {
		return err
	}

	q := r.URL.Query()
	st := sv.Type()
	for i := 0; i < st.NumField(); i++ {
		field := st.Field(i)
		fv := sv.Field(i)
		if !field.IsExported() || !fv.CanSet() {
			continue
		}

		name := resolveParamName(field, "query", SourceQuery)
		if name == "" {
			continue
		}

		values, exists := q[name]
		if !exists || len(values) == 0 {
			continue
		}

		raw := strings.TrimSpace(values[0])
		if err := setFieldFromString(fv, raw); err != nil {
			return fmt.Errorf("invalid %s: %w", name, err)
		}
	}

	return Struct(dst, SourceQuery)
}

func BindPath(r *http.Request, dst any) error {
	if r == nil {
		return fmt.Errorf("request is required")
	}

	sv, err := ensureStructPtr(dst)
	if err != nil {
		return err
	}

	st := sv.Type()
	for i := 0; i < st.NumField(); i++ {
		field := st.Field(i)
		fv := sv.Field(i)
		if !field.IsExported() || !fv.CanSet() {
			continue
		}

		rawTag := strings.TrimSpace(field.Tag.Get("path"))
		if rawTag == "" || rawTag == "-" {
			continue
		}
		name := cleanTagName(rawTag)
		if name == "" {
			continue
		}

		raw := strings.TrimSpace(r.PathValue(name))
		if raw == "" {
			continue
		}

		if err := setFieldFromString(fv, raw); err != nil {
			return fmt.Errorf("invalid %s: %w", name, err)
		}
	}

	return nil
}

func BindPUTJSON(r *http.Request, dst any) error {
	if r == nil || r.Body == nil {
		return fmt.Errorf("request body is required")
	}
	if _, err := ensureStructPtr(dst); err != nil {
		return err
	}
	if err := json.UnmarshalRead(r.Body, dst, jsonutil.UnmarshalOptions()); err != nil {
		return fmt.Errorf("invalid JSON payload: %w", err)
	}
	if err := BindPath(r, dst); err != nil {
		return err
	}
	return Struct(dst, SourceJSON)
}

func resolveParamName(field reflect.StructField, tagKey string, src Source) string {
	if raw := strings.TrimSpace(field.Tag.Get(tagKey)); raw != "" && raw != "-" {
		if name := cleanTagName(raw); name != "" {
			return name
		}
	}
	return resolveFieldName(field, src)
}

func cleanTagName(raw string) string {
	if idx := strings.IndexByte(raw, ','); idx >= 0 {
		raw = raw[:idx]
	}
	raw = strings.TrimSpace(raw)
	if raw == "" || raw == "-" {
		return ""
	}
	return raw
}
