package jsonutil

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
)

func MarshalOptions() json.Options {
	return json.WithMarshalers(DurationMarshalers)
}

func PrettyMarshalOptions() json.Options {
	return json.JoinOptions(
		MarshalOptions(),
		jsontext.WithIndent("  "),
	)
}

func UnmarshalOptions() json.Options {
	return json.WithUnmarshalers(DurationUnmarshalers)
}
