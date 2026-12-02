package enum

type KeypairAlgorithm uint8

const (
	KeypairAlgorithmEdDSA KeypairAlgorithm = iota + 1
	KeypairAlgorithmES256
)

var keypairAlgorithmNames = map[KeypairAlgorithm]string{
	KeypairAlgorithmEdDSA: "EdDSA",
	KeypairAlgorithmES256: "ES256",
}

var keypairAlgorithmValues = map[string]KeypairAlgorithm{
	"EdDSA": KeypairAlgorithmEdDSA,
	"ES256": KeypairAlgorithmES256,
}

func (a KeypairAlgorithm) Valid() bool    { return enumValid(keypairAlgorithmNames, a) }
func (a KeypairAlgorithm) String() string { return enumString(keypairAlgorithmNames, a) }

func (a KeypairAlgorithm) MarshalJSON() ([]byte, error) {
	return enumMarshalJSON(keypairAlgorithmNames, a)
}

func (a *KeypairAlgorithm) UnmarshalJSON(data []byte) error {
	return enumUnmarshalJSON(keypairAlgorithmValues, data, a)
}

func (a KeypairAlgorithm) MarshalText() ([]byte, error) {
	return enumMarshalText(keypairAlgorithmNames, a)
}

func (a *KeypairAlgorithm) UnmarshalText(data []byte) error {
	return enumUnmarshalText(keypairAlgorithmValues, data, a)
}

func KeypairAlgorithmOptions() []Option {
	return enumOptions(keypairAlgorithmNames)
}

var keypairAlgorithmKeyTypes = map[KeypairAlgorithm]string{
	KeypairAlgorithmEdDSA: "OKP",
	KeypairAlgorithmES256: "EC",
}

func (a KeypairAlgorithm) KeyType() string {
	if kty, ok := keypairAlgorithmKeyTypes[a]; ok {
		return kty
	}
	return ""
}

var keypairAlgorithmCurves = map[KeypairAlgorithm]string{
	KeypairAlgorithmEdDSA: "Ed25519",
	KeypairAlgorithmES256: "P-256",
}

func (a KeypairAlgorithm) KeyCurve() string {
	if crv, ok := keypairAlgorithmCurves[a]; ok {
		return crv
	}
	return ""
}

type KeypairStatus uint8

const (
	KeypairStatusActive KeypairStatus = iota + 1
	KeypairStatusGrace
	KeypairStatusRetired
)

var keypairStatusNames = map[KeypairStatus]string{
	KeypairStatusActive:  "active",
	KeypairStatusGrace:   "grace",
	KeypairStatusRetired: "retired",
}

var keypairStatusValues = map[string]KeypairStatus{
	"active":  KeypairStatusActive,
	"grace":   KeypairStatusGrace,
	"retired": KeypairStatusRetired,
}

func (s KeypairStatus) Valid() bool    { return enumValid(keypairStatusNames, s) }
func (s KeypairStatus) String() string { return enumString(keypairStatusNames, s) }

func (s KeypairStatus) MarshalJSON() ([]byte, error) {
	return enumMarshalJSON(keypairStatusNames, s)
}

func (s *KeypairStatus) UnmarshalJSON(data []byte) error {
	return enumUnmarshalJSON(keypairStatusValues, data, s)
}

func (s KeypairStatus) MarshalText() ([]byte, error) {
	return enumMarshalText(keypairStatusNames, s)
}

func (s *KeypairStatus) UnmarshalText(data []byte) error {
	return enumUnmarshalText(keypairStatusValues, data, s)
}

func KeypairStatusOptions() []Option {
	return enumOptions(keypairStatusNames)
}
