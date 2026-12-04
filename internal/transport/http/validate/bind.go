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

	err = bindNestedStruct(sv, "", SourceForm, func(field reflect.StructField, fullPath, fieldName string) (string, bool) {
		name := resolveParamName(field, "form", SourceForm)
		if name == "" {
			return "", false
		}
		pathKey := joinFieldPath(strings.TrimSuffix(fullPath, "."+fieldName), name)
		if pathKey == fieldName {
			pathKey = fullPath
		}
		if v, ok := lookupFirstValue(r.Form, pathKey, name); ok {
			return strings.TrimSpace(v), true
		}
		return "", false
	})
	if err != nil {
		return err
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
	err = bindNestedStruct(sv, "", SourceQuery, func(field reflect.StructField, fullPath, fieldName string) (string, bool) {
		name := resolveParamName(field, "query", SourceQuery)
		if name == "" {
			return "", false
		}
		prefix := ""
		if idx := strings.LastIndexByte(fullPath, '.'); idx >= 0 {
			prefix = fullPath[:idx]
		}
		pathKey := joinFieldPath(prefix, name)
		if v, ok := lookupFirstValue(q, pathKey, name); ok {
			return strings.TrimSpace(v), true
		}
		return "", false
	})
	if err != nil {
		return err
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

	err = bindNestedStruct(sv, "", SourcePath, func(field reflect.StructField, fullPath, fieldName string) (string, bool) {
		name := resolvePathName(field)
		if name == "" {
			return "", false
		}
		raw := strings.TrimSpace(r.PathValue(name))
		if raw == "" {
			return "", false
		}
		return raw, true
	})
	if err != nil {
		return err
	}

	return Struct(dst, SourcePath)
}

func bindNestedStruct(
	sv reflect.Value,
	prefix string,
	src Source,
	extract func(field reflect.StructField, fullPath, fieldName string) (string, bool),
) error {
	st := sv.Type()
	for i := 0; i < st.NumField(); i++ {
		field := st.Field(i)
		fv := sv.Field(i)
		if !field.IsExported() || !fv.CanSet() {
			continue
		}

		fieldName := resolveFieldName(field, src)
		nextPrefix := prefix
		if !(field.Anonymous && fieldName == field.Name && field.Tag.Get(string(src)) == "") {
			nextPrefix = joinFieldPath(prefix, fieldName)
		}

		if isStructOrStructPtr(fv.Type()) {
			if fv.Kind() == reflect.Pointer {
				if fv.IsNil() {
					// 先用临时实例探测是否有子字段匹配，避免给空指针结构体无意义分配内存
					tmpPtr := reflect.New(fv.Type().Elem())
					if err := bindNestedStruct(tmpPtr.Elem(), nextPrefix, src, extract); err != nil {
						return err
					}
					if !tmpPtr.Elem().IsZero() {
						fv.Set(tmpPtr)
					}
					continue
				}
				if err := bindNestedStruct(fv.Elem(), nextPrefix, src, extract); err != nil {
					return err
				}
				continue
			}

			if err := bindNestedStruct(fv, nextPrefix, src, extract); err != nil {
				return err
			}
			continue
		}

		raw, ok := extract(field, nextPrefix, fieldName)
		if !ok {
			continue
		}

		if err := setFieldFromString(fv, raw); err != nil {
			label := nextPrefix
			if label == "" {
				label = fieldName
			}
			return fmt.Errorf("invalid %s: %w", label, err)
		}
	}
	return nil
}

func isStructOrStructPtr(t reflect.Type) bool {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	return t.Kind() == reflect.Struct
}

func lookupFirstValue(values map[string][]string, keys ...string) (string, bool) {
	for _, k := range keys {
		if k == "" {
			continue
		}
		if vals, ok := values[k]; ok && len(vals) > 0 {
			return vals[0], true
		}
	}
	return "", false
}

func resolvePathName(field reflect.StructField) string {
	rawTag := strings.TrimSpace(field.Tag.Get("path"))
	if rawTag == "" || rawTag == "-" {
		return ""
	}
	return cleanTagName(rawTag)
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
