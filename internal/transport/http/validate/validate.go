package validate

import (
	"fmt"
	"net/http"
	"reflect"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

type Source string

const (
	SourceJSON Source = "json"
	SourceForm Source = "form"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)

func IsUUID(v any) bool {
	s, ok := extractNonEmptyUUIDString(v)
	if !ok {
		return true
	}
	return uuidPattern.MatchString(s)
}

func ValidateUUID(field string, v any, required bool) error {
	s, ok := extractNonEmptyUUIDString(v)
	if !ok {
		if required {
			return fmt.Errorf("%s is required", field)
		}
		return nil
	}
	if !uuidPattern.MatchString(s) {
		return fmt.Errorf("%s must be a valid uuid", field)
	}
	return nil
}

func extractNonEmptyUUIDString(v any) (string, bool) {
	if v == nil {
		return "", false
	}

	rv := reflect.ValueOf(v)
	for rv.Kind() == reflect.Pointer || rv.Kind() == reflect.Interface {
		if rv.IsNil() {
			return "", false
		}
		rv = rv.Elem()
	}

	if rv.Kind() == reflect.String {
		s := strings.TrimSpace(rv.String())
		if s == "" {
			return "", false
		}
		return s, true
	}

	// Support google/uuid.UUID
	if rv.Kind() == reflect.Array && rv.Len() == 16 && rv.Type().Name() == "UUID" {
		if rv.IsZero() {
			return "", false
		}
		var b [16]byte
		for i := range 16 {
			b[i] = byte(rv.Index(i).Uint())
		}
		formatted := fmt.Sprintf(
			"%08x-%04x-%04x-%04x-%012x",
			b[0:4], b[4:6], b[6:8], b[8:10], b[10:16],
		)
		return formatted, true
	}

	return "", false
}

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

func BindAndValidateForm(r *http.Request, dst any) error {
	if err := r.ParseForm(); err != nil {
		return fmt.Errorf("failed to parse form: %w", err)
	}

	rv := reflect.ValueOf(dst)
	if rv.Kind() != reflect.Pointer || rv.IsNil() || rv.Elem().Kind() != reflect.Struct {
		return fmt.Errorf("dst must be a non-nil struct pointer")
	}

	sv := rv.Elem()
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

func resolveFieldName(field reflect.StructField, src Source) string {
	var raw string
	switch src {
	case SourceJSON:
		raw = field.Tag.Get("json")
	case SourceForm:
		raw = field.Tag.Get("form")
	default:
		if raw = field.Tag.Get("json"); raw == "" {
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

func setFieldFromString(fv reflect.Value, raw string) error {
	if fv.Kind() == reflect.Pointer {
		if raw == "" {
			return nil
		}
		if fv.IsNil() {
			fv.Set(reflect.New(fv.Type().Elem()))
		}
		return setFieldFromString(fv.Elem(), raw)
	}

	switch fv.Kind() {
	case reflect.String:
		fv.SetString(raw)
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		n, err := strconv.ParseInt(raw, 10, fv.Type().Bits())
		if err != nil {
			return err
		}
		fv.SetInt(n)
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		n, err := strconv.ParseUint(raw, 10, fv.Type().Bits())
		if err != nil {
			return err
		}
		fv.SetUint(n)
	case reflect.Float32, reflect.Float64:
		f, err := strconv.ParseFloat(raw, fv.Type().Bits())
		if err != nil {
			return err
		}
		fv.SetFloat(f)
	case reflect.Bool:
		b, err := strconv.ParseBool(raw)
		if err != nil {
			return err
		}
		fv.SetBool(b)
	default:
		return fmt.Errorf("unsupported kind %s", fv.Kind())
	}
	return nil
}

func unwrapValue(val reflect.Value) (reflect.Value, bool) {
	for val.Kind() == reflect.Pointer || val.Kind() == reflect.Interface {
		if val.IsNil() {
			return reflect.Value{}, false
		}
		val = val.Elem()
	}
	return val, true
}

func isZeroOrEmpty(val reflect.Value) bool {
	unwrapped, ok := unwrapValue(val)
	if !ok {
		return true
	}
	switch unwrapped.Kind() {
	case reflect.String:
		return strings.TrimSpace(unwrapped.String()) == ""
	case reflect.Slice, reflect.Map, reflect.Array:
		return unwrapped.Len() == 0
	default:
		return unwrapped.IsZero()
	}
}

func measureValue(val reflect.Value) (int64, bool) {
	switch val.Kind() {
	case reflect.String:
		return int64(utf8.RuneCountInString(strings.TrimSpace(val.String()))), true
	case reflect.Slice, reflect.Map, reflect.Array:
		return int64(val.Len()), true
	case reflect.Int, reflect.Int8, reflect.Int16, reflect.Int32, reflect.Int64:
		return val.Int(), true
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64, reflect.Uintptr:
		return int64(val.Uint()), true
	default:
		return 0, false
	}
}
