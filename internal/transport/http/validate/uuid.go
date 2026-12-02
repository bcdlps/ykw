package validate

import (
	"fmt"
	"reflect"
	"regexp"
	"strings"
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
