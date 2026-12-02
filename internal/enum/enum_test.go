package enum

import (
	"encoding"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"testing"
)

type EnumValue interface {
	~uint8
	fmt.Stringer
	json.Marshaler
	encoding.TextMarshaler
	Valid() bool
}

type enumCase[T EnumValue] struct {
	name       string
	val        T
	wantValid  bool
	wantString string
	wantJSON   string
	wantText   string
	wantErr    error
}

func runEnumSuite[T EnumValue](
	t *testing.T,
	cases []enumCase[T],
	unmarshalJSON func([]byte, *T) error,
	unmarshalText func([]byte, *T) error,
	optionsFn func() []Option,
	wantOptions []Option,
) {
	t.Helper()

	for _, tc := range cases {
		tc := tc
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.val.Valid(); got != tc.wantValid {
				t.Fatalf("Valid() = %v, want %v", got, tc.wantValid)
			}

			if got := tc.val.String(); got != tc.wantString {
				t.Fatalf("String() = %q, want %q", got, tc.wantString)
			}

			gotJSONBytes, err := tc.val.MarshalJSON()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("MarshalJSON() error = %v, want %v", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("MarshalJSON() unexpected error: %v", err)
				}
				if string(gotJSONBytes) != tc.wantJSON {
					t.Fatalf("MarshalJSON() = %s, want %s", gotJSONBytes, tc.wantJSON)
				}

				var decodedJSON T
				if err := unmarshalJSON(gotJSONBytes, &decodedJSON); err != nil {
					t.Fatalf("UnmarshalJSON() unexpected error: %v", err)
				}
				if decodedJSON != tc.val {
					t.Fatalf("roundtrip JSON = %v, want %v", decodedJSON, tc.val)
				}
			}

			gotTextBytes, err := tc.val.MarshalText()
			if tc.wantErr != nil {
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("MarshalText() error = %v, want %v", err, tc.wantErr)
				}
			} else {
				if err != nil {
					t.Fatalf("MarshalText() unexpected error: %v", err)
				}
				if string(gotTextBytes) != tc.wantText {
					t.Fatalf("MarshalText() = %s, want %s", gotTextBytes, tc.wantText)
				}

				var decodedText T
				if err := unmarshalText(gotTextBytes, &decodedText); err != nil {
					t.Fatalf("UnmarshalText() unexpected error: %v", err)
				}
				if decodedText != tc.val {
					t.Fatalf("roundtrip Text = %v, want %v", decodedText, tc.val)
				}
			}
		})
	}

	t.Run("options", func(t *testing.T) {
		gotOpts := optionsFn()
		if !reflect.DeepEqual(gotOpts, wantOptions) {
			t.Fatalf("Options() = %+v, want %+v", gotOpts, wantOptions)
		}
	})
}

func TestAppType(t *testing.T) {
	cases := []enumCase[AppType]{
		{
			name:       "public",
			val:        AppTypePublic,
			wantValid:  true,
			wantString: "public",
			wantJSON:   `"public"`,
			wantText:   "public",
		},
		{
			name:       "confidential",
			val:        AppTypeConfidential,
			wantValid:  true,
			wantString: "confidential",
			wantJSON:   `"confidential"`,
			wantText:   "confidential",
		},
		{
			name:       "zero value",
			val:        0,
			wantValid:  false,
			wantString: "unknown",
			wantErr:    ErrInvalidValue,
		},
		{
			name:       "out of range",
			val:        99,
			wantValid:  false,
			wantString: "unknown",
			wantErr:    ErrInvalidValue,
		},
	}

	wantOpts := []Option{
		{Value: 1, Label: "public"},
		{Value: 2, Label: "confidential"},
	}

	runEnumSuite(
		t,
		cases,
		func(data []byte, dst *AppType) error { return dst.UnmarshalJSON(data) },
		func(data []byte, dst *AppType) error { return dst.UnmarshalText(data) },
		AppTypeOptions,
		wantOpts,
	)
}

func TestKeypairAlgorithm(t *testing.T) {
	cases := []enumCase[KeypairAlgorithm]{
		{
			name:       "EdDSA",
			val:        KeypairAlgorithmEdDSA,
			wantValid:  true,
			wantString: "EdDSA",
			wantJSON:   `"EdDSA"`,
			wantText:   "EdDSA",
		},
		{
			name:       "ES256",
			val:        KeypairAlgorithmES256,
			wantValid:  true,
			wantString: "ES256",
			wantJSON:   `"ES256"`,
			wantText:   "ES256",
		},
		{
			name:       "zero value",
			val:        0,
			wantValid:  false,
			wantString: "unknown",
			wantErr:    ErrInvalidValue,
		},
	}

	wantOpts := []Option{
		{Value: 1, Label: "EdDSA"},
		{Value: 2, Label: "ES256"},
	}

	runEnumSuite(
		t,
		cases,
		func(data []byte, dst *KeypairAlgorithm) error { return dst.UnmarshalJSON(data) },
		func(data []byte, dst *KeypairAlgorithm) error { return dst.UnmarshalText(data) },
		KeypairAlgorithmOptions,
		wantOpts,
	)
}

func TestKeypairStatus(t *testing.T) {
	cases := []enumCase[KeypairStatus]{
		{
			name:       "active",
			val:        KeypairStatusActive,
			wantValid:  true,
			wantString: "active",
			wantJSON:   `"active"`,
			wantText:   "active",
		},
		{
			name:       "grace",
			val:        KeypairStatusGrace,
			wantValid:  true,
			wantString: "grace",
			wantJSON:   `"grace"`,
			wantText:   "grace",
		},
		{
			name:       "retired",
			val:        KeypairStatusRetired,
			wantValid:  true,
			wantString: "retired",
			wantJSON:   `"retired"`,
			wantText:   "retired",
		},
		{
			name:       "zero value",
			val:        0,
			wantValid:  false,
			wantString: "unknown",
			wantErr:    ErrInvalidValue,
		},
	}

	wantOpts := []Option{
		{Value: 1, Label: "active"},
		{Value: 2, Label: "grace"},
		{Value: 3, Label: "retired"},
	}

	runEnumSuite(
		t,
		cases,
		func(data []byte, dst *KeypairStatus) error { return dst.UnmarshalJSON(data) },
		func(data []byte, dst *KeypairStatus) error { return dst.UnmarshalText(data) },
		KeypairStatusOptions,
		wantOpts,
	)
}

func TestSessionAuthMethod(t *testing.T) {
	cases := []enumCase[SessionAuthMethod]{
		{
			name:       "password",
			val:        SessionAuthMethodPassword,
			wantValid:  true,
			wantString: "password",
			wantJSON:   `"password"`,
			wantText:   "password",
		},
		{
			name:       "oauth",
			val:        SessionAuthMethodOAuth,
			wantValid:  true,
			wantString: "oauth",
			wantJSON:   `"oauth"`,
			wantText:   "oauth",
		},
		{
			name:       "zero value",
			val:        0,
			wantValid:  false,
			wantString: "unknown",
			wantErr:    ErrInvalidValue,
		},
	}

	wantOpts := []Option{
		{Value: 1, Label: "password"},
		{Value: 2, Label: "oauth"},
	}

	runEnumSuite(
		t,
		cases,
		func(data []byte, dst *SessionAuthMethod) error { return dst.UnmarshalJSON(data) },
		func(data []byte, dst *SessionAuthMethod) error { return dst.UnmarshalText(data) },
		SessionAuthMethodOptions,
		wantOpts,
	)
}

func TestUnmarshalErrors(t *testing.T) {
	var nilAppType *AppType
	if err := nilAppType.UnmarshalJSON([]byte(`"public"`)); !errors.Is(err, ErrNilDestination) {
		t.Fatalf("UnmarshalJSON(nil dst) error = %v, want %v", err, ErrNilDestination)
	}
	if err := nilAppType.UnmarshalText([]byte("public")); !errors.Is(err, ErrNilDestination) {
		t.Fatalf("UnmarshalText(nil dst) error = %v, want %v", err, ErrNilDestination)
	}

	invalidJSONCases := []struct {
		name    string
		input   string
		wantErr error
	}{
		{
			name:    "number instead of string",
			input:   `1`,
			wantErr: ErrNotStringJSON,
		},
		{
			name:    "boolean instead of string",
			input:   `true`,
			wantErr: ErrNotStringJSON,
		},
		{
			name:    "object instead of string",
			input:   `{}`,
			wantErr: ErrNotStringJSON,
		},
		{
			name:    "unknown string value",
			input:   `"internal"`,
			wantErr: ErrInvalidValue,
		},
	}

	for _, tc := range invalidJSONCases {
		tc := tc
		t.Run("json_"+tc.name, func(t *testing.T) {
			var got AppType
			err := got.UnmarshalJSON([]byte(tc.input))
			if !errors.Is(err, tc.wantErr) {
				t.Fatalf("UnmarshalJSON(%s) error = %v, want %v", tc.input, err, tc.wantErr)
			}
		})
	}

	t.Run("text_unknown_value", func(t *testing.T) {
		var got AppType
		err := got.UnmarshalText([]byte("internal"))
		if !errors.Is(err, ErrInvalidValue) {
			t.Fatalf("UnmarshalText() error = %v, want %v", err, ErrInvalidValue)
		}
	})
}
