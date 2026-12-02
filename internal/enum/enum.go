package enum

import (
	"encoding/json/v2"
	"errors"
	"fmt"
	"sort"
)

var (
	ErrInvalidValue  = errors.New("invalid enum value")
	ErrNotStringJSON = errors.New("enum JSON value must be a string")
)

func enumValid[T comparable](names map[T]string, v T) bool {
	_, ok := names[v]
	return ok
}

func enumString[T comparable](names map[T]string, v T) string {
	if name, ok := names[v]; ok {
		return name
	}
	return "unknown"
}

func enumMarshalJSON[T comparable](names map[T]string, v T) ([]byte, error) {
	name, ok := names[v]
	if !ok {
		return nil, fmt.Errorf("%w: %v", ErrInvalidValue, v)
	}
	b, err := json.Marshal(name)
	if err != nil {
		return nil, fmt.Errorf("marshal enum JSON: %w", err)
	}
	return b, nil
}

func enumUnmarshalJSON[T comparable](values map[string]T, data []byte, dst *T) error {
	if dst == nil {
		return errors.New("enum destination pointer is nil")
	}
	var s string
	if err := json.Unmarshal(data, &s); err != nil {
		return fmt.Errorf("%w: %w", ErrNotStringJSON, err)
	}
	v, ok := values[s]
	if !ok {
		return fmt.Errorf("%w: %q", ErrInvalidValue, s)
	}
	*dst = v
	return nil
}

func enumMarshalText[T comparable](names map[T]string, v T) ([]byte, error) {
	name, ok := names[v]
	if !ok {
		return nil, fmt.Errorf("%w: %v", ErrInvalidValue, v)
	}
	return []byte(name), nil
}

func enumUnmarshalText[T comparable](values map[string]T, data []byte, dst *T) error {
	if dst == nil {
		return errors.New("enum destination pointer is nil")
	}
	s := string(data)
	v, ok := values[s]
	if !ok {
		return fmt.Errorf("%w: %q", ErrInvalidValue, s)
	}
	*dst = v
	return nil
}

type Option struct {
	Value uint8  `json:"value"`
	Label string `json:"label"`
}

func enumOptions[T ~uint8](names map[T]string) []Option {
	opts := make([]Option, 0, len(names))
	for v, name := range names {
		opts = append(opts, Option{Value: uint8(v), Label: name})
	}
	sort.Slice(opts, func(i, j int) bool { return opts[i].Value < opts[j].Value })
	return opts
}
