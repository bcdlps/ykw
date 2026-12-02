package enum

type Realm uint8

const (
	RealmAdmin Realm = iota + 1
	RealmApp
)

var realmNames = map[Realm]string{
	RealmAdmin: "admin",
	RealmApp:   "app",
}

var realmValues = map[string]Realm{
	"admin": RealmAdmin,
	"app":   RealmApp,
}

func (r Realm) Valid() bool    { return enumValid(realmNames, r) }
func (r Realm) String() string { return enumString(realmNames, r) }

func (r Realm) MarshalJSON() ([]byte, error) {
	return enumMarshalJSON(realmNames, r)
}

func (r *Realm) UnmarshalJSON(data []byte) error {
	return enumUnmarshalJSON(realmValues, data, r)
}

func (r Realm) MarshalText() ([]byte, error) {
	return enumMarshalText(realmNames, r)
}

func (r *Realm) UnmarshalText(data []byte) error {
	return enumUnmarshalText(realmValues, data, r)
}

func RealmOptions() []Option {
	return enumOptions(realmNames)
}
