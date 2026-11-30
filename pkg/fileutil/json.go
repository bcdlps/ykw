package fileutil

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"time"
)

var durationMarshalers = json.MarshalToFunc[time.Duration](
	func(enc *jsontext.Encoder, d time.Duration) error {
		return enc.WriteToken(jsontext.String(d.String()))
	},
)

var durationUnmarshalers = json.UnmarshalFromFunc(
	func(dec *jsontext.Decoder, d *time.Duration) error {
		value, err := dec.ReadValue()
		if err != nil {
			return err
		}

		var s string
		if err := json.Unmarshal(value, &s); err != nil {
			return fmt.Errorf("duration must be a string: %w", err)
		}

		v, err := time.ParseDuration(s)
		if err != nil {
			return fmt.Errorf("invalid duration %q: %w", s, err)
		}

		*d = v
		return nil
	},
)

func isNilPointer(v any) bool {
	if v == nil {
		return false
	}

	rv := reflect.ValueOf(v)
	return rv.Kind() == reflect.Pointer && rv.IsNil()
}

func WriteJSON[T any](path string, v T) error {
	if path == "" {
		return errors.New("path can't be empty")
	}
	if isNilPointer(v) {
		return errors.New("value can't be a nil pointer")
	}

	data, err := json.Marshal(
		v,
		jsontext.WithIndent("  "),
		json.WithMarshalers(durationMarshalers),
	)
	if err != nil {
		return fmt.Errorf("marshal json failed: %w", err)
	}

	data = append(data, '\n')

	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create dir %q failed: %w", dir, err)
		}
	}

	tmpFile, err := os.CreateTemp(dir, ".tmp-*.json")
	if err != nil {
		return fmt.Errorf("create temp file in %q failed: %w", dir, err)
	}

	tmpName := tmpFile.Name()

	cleanup := func() {
		_ = os.Remove(tmpName)
	}

	if _, err := tmpFile.Write(data); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("write temp file %q failed: %w", tmpName, err)
	}

	if err := tmpFile.Sync(); err != nil {
		_ = tmpFile.Close()
		cleanup()
		return fmt.Errorf("sync temp file %q failed: %w", tmpName, err)
	}

	if err := tmpFile.Close(); err != nil {
		cleanup()
		return fmt.Errorf("close temp file %q failed: %w", tmpName, err)
	}

	if err := os.Chmod(tmpName, 0644); err != nil {
		cleanup()
		return fmt.Errorf("chmod temp file %q failed: %w", tmpName, err)
	}

	if err := os.Rename(tmpName, path); err != nil {
		cleanup()
		return fmt.Errorf("rename temp file %q to %q failed: %w", tmpName, path, err)
	}

	return nil
}

func ReadJSON[T any](path string, dst *T) error {
	if path == "" {
		return errors.New("path can't be empty")
	}
	if dst == nil {
		return errors.New("dst can't be nil")
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("read json file %q failed: %w", path, err)
	}

	if err := json.Unmarshal(
		data,
		dst,
		json.WithUnmarshalers(durationUnmarshalers),
	); err != nil {
		return fmt.Errorf("unmarshal json from %q failed: %w", path, err)
	}

	return nil
}

func ParseInt64(s string) (int64, error) {
	return strconv.ParseInt(s, 10, 64)
}
