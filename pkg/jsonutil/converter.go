package jsonutil

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
)

func StringSliceToJSONValue(vals []string) (jsontext.Value, error) {
	if vals == nil {
		vals = []string{}
	}
	b, err := json.Marshal(vals)
	if err != nil {
		return nil, fmt.Errorf("marshal string slice to json value: %w", err)
	}
	return jsontext.Value(b), nil
}
