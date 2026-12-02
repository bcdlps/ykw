package validate

import (
	"fmt"
	"reflect"
	"strconv"
	"strings"
)

type Source string

const (
	SourceJSON  Source = "json"
	SourceForm  Source = "form"
	SourceQuery Source = "query"
	SourcePath  Source = "path"
)

func Struct(v any, src Source) error {
	rv := reflect.ValueOf(v)
	if rv.Kind() == reflect.Pointer {
		if rv.IsNil() {
			return nil
		}
		rv = rv.Elem()
	}
	if rv.Kind() != reflect.Struct {
		return nil
	}

	rt := rv.Type()
	var problems []string

	for i := 0; i < rt.NumField(); i++ {
		field := rt.Field(i)
		if !field.IsExported() {
			continue
		}

		tag := strings.TrimSpace(field.Tag.Get("validate"))
		if tag == "" || tag == "-" {
			continue
		}

		name := resolveFieldName(field, src)
		val := rv.Field(i)

		for _, rule := range strings.Split(tag, ",") {
			rule = strings.TrimSpace(rule)
			if rule == "" {
				continue
			}
			if err := applyRule(name, val, rule); err != nil {
				problems = append(problems, err.Error())
			}
		}
	}

	if len(problems) > 0 {
		return fmt.Errorf("validation failed: %s", strings.Join(problems, "; "))
	}
	return nil
}

func resolveFieldName(field reflect.StructField, src Source) string {
	var raw string
	switch src {
	case SourceJSON:
		raw = field.Tag.Get("json")
		if raw == "" || raw == "-" {
			raw = field.Tag.Get("path")
		}
	case SourceForm:
		raw = field.Tag.Get("form")
	case SourceQuery:
		raw = field.Tag.Get("query")
	case SourcePath:
		raw = field.Tag.Get("path")
	}
	if raw == "" {
		raw = field.Tag.Get("json")
		if raw == "" {
			raw = field.Tag.Get("form")
		}
	}

	if raw != "" && raw != "-" {
		if idx := strings.IndexByte(raw, ','); idx >= 0 {
			raw = raw[:idx]
		}
		raw = strings.TrimSpace(raw)
		if raw != "" && raw != "-" {
			return raw
		}
	}
	return field.Name
}

func applyRule(name string, val reflect.Value, rule string) error {
	if rule == "required" {
		if isZeroOrEmpty(val) {
			return fmt.Errorf("%s is required", name)
		}
		return nil
	}

	if rule == "enum" {
		return applyEnumRule(name, val)
	}

	if rule == "uuid" {
		return applyUUIDRule(name, val)
	}

	unwrapped, ok := unwrapValue(val)
	if !ok {
		return nil
	}

	if after, ok0 := strings.CutPrefix(rule, "min="); ok0 {
		minVal, err := strconv.ParseInt(after, 10, 64)
		if err != nil {
			return nil
		}
		if n, measurable := measureValue(unwrapped); measurable && n < minVal {
			return fmt.Errorf("%s must be at least %d", name, minVal)
		}
		return nil
	}

	if after, ok0 := strings.CutPrefix(rule, "max="); ok0 {
		maxVal, err := strconv.ParseInt(after, 10, 64)
		if err != nil {
			return nil
		}
		if n, measurable := measureValue(unwrapped); measurable && n > maxVal {
			return fmt.Errorf("%s must be at most %d", name, maxVal)
		}
		return nil
	}

	if after, ok0 := strings.CutPrefix(rule, "oneof="); ok0 {
		if unwrapped.Kind() == reflect.String {
			s := strings.TrimSpace(unwrapped.String())
			if s == "" {
				return nil
			}
			allowed := strings.Split(after, "|")
			for _, item := range allowed {
				if s == strings.TrimSpace(item) {
					return nil
				}
			}
			return fmt.Errorf("%s must be one of [%s]", name, strings.Join(allowed, ", "))
		}
	}

	return nil
}

func applyUUIDRule(name string, val reflect.Value) error {
	if !val.IsValid() {
		return nil
	}
	s, ok := extractNonEmptyUUIDString(val.Interface())
	if !ok {
		return nil
	}
	if !uuidPattern.MatchString(s) {
		return fmt.Errorf("%s must be a valid uuid", name)
	}
	return nil
}

func applyEnumRule(name string, val reflect.Value) error {
	unwrapped, ok := unwrapValue(val)
	if !ok {
		return nil
	}
	if unwrapped.CanInterface() {
		if v, ok := unwrapped.Interface().(interface{ Valid() bool }); ok {
			if !v.Valid() {
				return fmt.Errorf("%s is not a valid enum value", name)
			}
			return nil
		}
	}
	if unwrapped.CanAddr() {
		ptr := unwrapped.Addr()
		if ptr.CanInterface() {
			if v, ok := ptr.Interface().(interface{ Valid() bool }); ok {
				if !v.Valid() {
					return fmt.Errorf("%s is not a valid enum value", name)
				}
				return nil
			}
		}
	}
	return fmt.Errorf("%s does not implement Valid() bool", name)
}
