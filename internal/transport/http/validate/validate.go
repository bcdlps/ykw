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
	if v == nil {
		return nil
	}
	var errs ValidationErrors
	validateValue("", reflect.ValueOf(v), src, &errs)
	if len(errs) > 0 {
		return errs
	}
	return nil
}

func joinFieldPath(prefix, name string) string {
	if prefix == "" {
		return name
	}
	if name == "" {
		return prefix
	}
	return prefix + "." + name
}

func validateValue(prefix string, rv reflect.Value, src Source, errs *ValidationErrors) {
	unwrapped, ok := unwrapValue(rv)
	if !ok {
		return
	}

	switch unwrapped.Kind() {
	case reflect.Struct:
		validateStruct(prefix, unwrapped, src, errs)
	case reflect.Slice, reflect.Array:
		for i := 0; i < unwrapped.Len(); i++ {
			elemPath := fmt.Sprintf("%s[%d]", prefix, i)
			validateValue(elemPath, unwrapped.Index(i), src, errs)
		}
	}
}

func validateStruct(prefix string, sv reflect.Value, src Source, errs *ValidationErrors) {
	rt := sv.Type()

	for i := 0; i < rt.NumField(); i++ {
		field := rt.Field(i)
		if !field.IsExported() {
			continue
		}

		fv := sv.Field(i)
		fieldName := resolveFieldName(field, src)
		fullPath := joinFieldPath(prefix, fieldName)

		tag := strings.TrimSpace(field.Tag.Get("validate"))
		if tag != "" && tag != "-" {
			for rule := range strings.SplitSeq(tag, ",") {
				rule = strings.TrimSpace(rule)
				if rule == "" {
					continue
				}
				if fe, ok := applyRule(fullPath, fv, rule); !ok {
					*errs = append(*errs, fe)
				}
			}
		}

		validateValue(fullPath, fv, src, errs)
	}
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

func applyRule(name string, val reflect.Value, rule string) (FieldError, bool) {
	if rule == "required" {
		if isZeroOrEmpty(val) {
			return FieldError{
				Field:   name,
				Rule:    "required",
				Message: fmt.Sprintf("%s is required", name),
			}, false
		}
		return FieldError{}, true
	}

	if rule == "enum" {
		return applyEnumRule(name, val)
	}

	if rule == "uuid" {
		return applyUUIDRule(name, val)
	}

	unwrapped, ok := unwrapValue(val)
	if !ok {
		return FieldError{}, true
	}

	if after, ok0 := strings.CutPrefix(rule, "min="); ok0 {
		minVal, err := strconv.ParseFloat(strings.TrimSpace(after), 64)
		if err != nil {
			return FieldError{
				Field:   name,
				Rule:    rule,
				Message: fmt.Sprintf("invalid min rule %q on %s", rule, name),
			}, false
		}
		if n, measurable := measureValue(unwrapped); measurable && n < minVal {
			return FieldError{
				Field:   name,
				Rule:    "min",
				Message: fmt.Sprintf("%s must be at least %v", name, minVal),
			}, false
		}
		return FieldError{}, true
	}

	if after, ok0 := strings.CutPrefix(rule, "max="); ok0 {
		maxVal, err := strconv.ParseFloat(strings.TrimSpace(after), 64)
		if err != nil {
			return FieldError{
				Field:   name,
				Rule:    rule,
				Message: fmt.Sprintf("invalid max rule %q on %s", rule, name),
			}, false
		}
		if n, measurable := measureValue(unwrapped); measurable && n > maxVal {
			return FieldError{
				Field:   name,
				Rule:    "max",
				Message: fmt.Sprintf("%s must be at most %v", name, maxVal),
			}, false
		}
		return FieldError{}, true
	}

	if after, ok0 := strings.CutPrefix(rule, "oneof="); ok0 {
		items := strings.Split(after, "|")

		switch unwrapped.Kind() {
		case reflect.String:
			s := strings.TrimSpace(unwrapped.String())
			if s == "" {
				return FieldError{}, true
			}
			for _, item := range items {
				if s == strings.TrimSpace(item) {
					return FieldError{}, true
				}
			}
			return FieldError{
				Field:   name,
				Rule:    "oneof",
				Message: fmt.Sprintf("%s must be one of [%s]", name, strings.Join(items, ", ")),
			}, false

		case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
			v := unwrapped.Int()
			if v == 0 {
				return FieldError{}, true
			}
			allowed := make([]string, 0, len(items))
			for _, item := range items {
				trimmed := strings.TrimSpace(item)
				if trimmed == "" {
					continue
				}
				candidate, err := strconv.ParseInt(trimmed, 10, 64)
				if err != nil {
					return FieldError{
						Field:   name,
						Rule:    rule,
						Message: fmt.Sprintf("invalid oneof rule %q on %s", rule, name),
					}, false
				}
				allowed = append(allowed, strconv.FormatInt(candidate, 10))
				if v == candidate {
					return FieldError{}, true
				}
			}
			return FieldError{
				Field:   name,
				Rule:    "oneof",
				Message: fmt.Sprintf("%s must be one of [%s]", name, strings.Join(allowed, ", ")),
			}, false

		default:
			return FieldError{
				Field:   name,
				Rule:    "oneof",
				Message: fmt.Sprintf("oneof rule on %s requires string or int type", name),
			}, false
		}
	}

	return FieldError{
		Field:   name,
		Rule:    rule,
		Message: fmt.Sprintf("unknown validation rule %q on %s", rule, name),
	}, false
}

func applyUUIDRule(name string, val reflect.Value) (FieldError, bool) {
	if !val.IsValid() {
		return FieldError{}, true
	}
	s, ok := extractNonEmptyUUIDString(val.Interface())
	if !ok {
		return FieldError{}, true
	}
	if !uuidPattern.MatchString(s) {
		return FieldError{
			Field:   name,
			Rule:    "uuid",
			Message: fmt.Sprintf("%s must be a valid uuid", name),
		}, false
	}
	return FieldError{}, true
}

func applyEnumRule(name string, val reflect.Value) (FieldError, bool) {
	unwrapped, ok := unwrapValue(val)
	if !ok {
		return FieldError{}, true
	}
	if unwrapped.CanInterface() {
		if v, ok := unwrapped.Interface().(interface{ Valid() bool }); ok {
			if !v.Valid() {
				return FieldError{
					Field:   name,
					Rule:    "enum",
					Message: fmt.Sprintf("%s is not a valid enum value", name),
				}, false
			}
			return FieldError{}, true
		}
	}
	if unwrapped.CanAddr() {
		ptr := unwrapped.Addr()
		if ptr.CanInterface() {
			if v, ok := ptr.Interface().(interface{ Valid() bool }); ok {
				if !v.Valid() {
					return FieldError{
						Field:   name,
						Rule:    "enum",
						Message: fmt.Sprintf("%s is not a valid enum value", name),
					}, false
				}
				return FieldError{}, true
			}
		}
	}
	return FieldError{
		Field:   name,
		Rule:    "enum",
		Message: fmt.Sprintf("%s does not implement Valid() bool", name),
	}, false
}
