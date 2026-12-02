package enum

type SessionAuthMethod uint8

const (
	SessionAuthMethodPassword SessionAuthMethod = iota + 1
	SessionAuthMethodOAuth
)

var sessionAuthMethodNames = map[SessionAuthMethod]string{
	SessionAuthMethodPassword: "password",
	SessionAuthMethodOAuth:    "oauth",
}

var sessionAuthMethodValues = map[string]SessionAuthMethod{
	"password": SessionAuthMethodPassword,
	"oauth":    SessionAuthMethodOAuth,
}

func (m SessionAuthMethod) Valid() bool    { return enumValid(sessionAuthMethodNames, m) }
func (m SessionAuthMethod) String() string { return enumString(sessionAuthMethodNames, m) }

func (m SessionAuthMethod) MarshalJSON() ([]byte, error) {
	return enumMarshalJSON(sessionAuthMethodNames, m)
}

func (m *SessionAuthMethod) UnmarshalJSON(data []byte) error {
	return enumUnmarshalJSON(sessionAuthMethodValues, data, m)
}

func (m SessionAuthMethod) MarshalText() ([]byte, error) {
	return enumMarshalText(sessionAuthMethodNames, m)
}

func (m *SessionAuthMethod) UnmarshalText(data []byte) error {
	return enumUnmarshalText(sessionAuthMethodValues, data, m)
}

func SessionAuthMethodOptions() []Option {
	return enumOptions(sessionAuthMethodNames)
}
