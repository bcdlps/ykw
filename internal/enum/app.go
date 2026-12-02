package enum

type AppType uint8

const (
	AppTypePublic AppType = iota + 1
	AppTypeConfidential
)

var appTypeNames = map[AppType]string{
	AppTypePublic:       "public",
	AppTypeConfidential: "confidential",
}

var appTypeValues = map[string]AppType{
	"public":       AppTypePublic,
	"confidential": AppTypeConfidential,
}

func (t AppType) Valid() bool    { return enumValid(appTypeNames, t) }
func (t AppType) String() string { return enumString(appTypeNames, t) }

func (t AppType) MarshalJSON() ([]byte, error) {
	return enumMarshalJSON(appTypeNames, t)
}

func (t *AppType) UnmarshalJSON(data []byte) error {
	return enumUnmarshalJSON(appTypeValues, data, t)
}

func (t AppType) MarshalText() ([]byte, error) {
	return enumMarshalText(appTypeNames, t)
}

func (t *AppType) UnmarshalText(data []byte) error {
	return enumUnmarshalText(appTypeValues, data, t)
}

func AppTypeOptions() []Option {
	return enumOptions(appTypeNames)
}
