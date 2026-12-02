package jsonutil

import (
	"encoding/json/jsontext"
	"encoding/json/v2"
	"fmt"
	"time"
)

var DurationMarshalers = json.MarshalToFunc[time.Duration](
	func(enc *jsontext.Encoder, d time.Duration) error {
		return enc.WriteToken(jsontext.String(d.String()))
	},
)

var DurationUnmarshalers = json.UnmarshalFromFunc(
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
