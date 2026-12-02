package jwks

import (
	"bcdlps/ykw/internal/enum"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"encoding/base64"
	"errors"
	"fmt"
	"sync"

	"github.com/google/uuid"
)

var (
	ErrKeyNotFound        = errors.New("jwk key not found")
	ErrUnsupportedAlg     = errors.New("unsupported jwk algorithm")
	ErrInvalidKey         = errors.New("invalid jwk key")
	ErrNoActiveKey        = errors.New("no active signing key")
	ErrMultipleActiveKeys = errors.New("multiple active signing keys")
)

const KeyUseSig = "sig"

type KeyRecord struct {
	AppID      int64
	Kid        uuid.UUID
	Alg        enum.KeypairAlgorithm
	Status     enum.KeypairStatus
	PublicKey  crypto.PublicKey
	PrivateKey crypto.Signer
}

// RFC 7517 / RFC 8037
type JWK struct {
	Kty string `json:"kty"`
	Use string `json:"use,omitempty"`
	Alg string `json:"alg,omitempty"`
	Kid string `json:"kid"`
	Crv string `json:"crv,omitempty"`
	X   string `json:"x,omitempty"`
	Y   string `json:"y,omitempty"`
}

type Document struct {
	Keys []JWK `json:"keys"`
}

type appState struct {
	activeSigner *KeyRecord
	byKid        map[uuid.UUID]KeyRecord
	jwksDoc      Document
}

type Manager struct {
	mu   sync.RWMutex
	apps map[int64]appState
}

func NewManager(records []KeyRecord) (*Manager, error) {
	m := &Manager{
		apps: make(map[int64]appState),
	}
	if err := m.Reload(records); err != nil {
		return nil, err
	}
	return m, nil
}

func (m *Manager) Reload(records []KeyRecord) error {
	nextApps, err := buildAppStates(records)
	if err != nil {
		return err
	}

	m.mu.Lock()
	defer m.mu.Unlock()
	m.apps = nextApps
	return nil
}

func (m *Manager) ActiveSigner(appID int64) (KeyRecord, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	state, ok := m.apps[appID]
	if !ok || state.activeSigner == nil {
		return KeyRecord{}, fmt.Errorf("%w: app %d", ErrNoActiveKey, appID)
	}
	return *state.activeSigner, nil
}

func (m *Manager) LookupPublicKey(appID int64, kid uuid.UUID, alg enum.KeypairAlgorithm) (crypto.PublicKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	state, ok := m.apps[appID]
	if !ok {
		return nil, fmt.Errorf("%w: app %d not found", ErrKeyNotFound, appID)
	}
	rec, ok := state.byKid[kid]
	if !ok || rec.Status == enum.KeypairStatusRetired {
		return nil, fmt.Errorf("%w: kid %s", ErrKeyNotFound, kid.String())
	}
	if alg != 0 {
		if !alg.Valid() {
			return nil, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg.String())
		}
		if rec.Alg != alg {
			return nil, fmt.Errorf("%w: expected %s, got %s", ErrUnsupportedAlg, rec.Alg.String(), alg.String())
		}
	}
	return rec.PublicKey, nil
}

func (m *Manager) Document(appID int64) (Document, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	state, ok := m.apps[appID]
	if !ok {
		return Document{}, fmt.Errorf("%w: app %d not found", ErrKeyNotFound, appID)
	}
	out := make([]JWK, len(state.jwksDoc.Keys))
	copy(out, state.jwksDoc.Keys)
	return Document{Keys: out}, nil
}

func buildAppStates(records []KeyRecord) (map[int64]appState, error) {
	grouped := make(map[int64][]KeyRecord)
	for _, rec := range records {
		if rec.AppID <= 0 {
			return nil, fmt.Errorf("%w: invalid app_id %d", ErrInvalidKey, rec.AppID)
		}
		grouped[rec.AppID] = append(grouped[rec.AppID], rec)
	}

	apps := make(map[int64]appState, len(grouped))
	for appID, appRecords := range grouped {
		state, err := buildAppState(appRecords)
		if err != nil {
			return nil, fmt.Errorf("app %d: %w", appID, err)
		}
		apps[appID] = state
	}
	return apps, nil
}

func buildAppState(records []KeyRecord) (appState, error) {
	state := appState{
		byKid: make(map[uuid.UUID]KeyRecord, len(records)),
	}
	keys := make([]JWK, 0, len(records))

	for _, rec := range records {
		if rec.Kid == uuid.Nil {
			return appState{}, fmt.Errorf("%w: empty kid", ErrInvalidKey)
		}
		if !rec.Status.Valid() {
			return appState{}, fmt.Errorf("%w: invalid key status %v for kid %s", ErrInvalidKey, rec.Status, rec.Kid.String())
		}
		if rec.PublicKey == nil && rec.PrivateKey != nil {
			rec.PublicKey = rec.PrivateKey.Public()
		}

		jwk, err := BuildJWK(rec.Kid, rec.Alg, rec.PublicKey)
		if err != nil {
			return appState{}, err
		}

		if rec.Status == enum.KeypairStatusActive {
			if state.activeSigner != nil {
				return appState{}, fmt.Errorf("%w: %s and %s", ErrMultipleActiveKeys, state.activeSigner.Kid.String(), rec.Kid.String())
			}
			if rec.PrivateKey == nil {
				return appState{}, fmt.Errorf("%w: active key %s missing private key", ErrInvalidKey, rec.Kid.String())
			}
			copied := rec
			state.activeSigner = &copied
		}

		state.byKid[rec.Kid] = rec
		if rec.Status != enum.KeypairStatusRetired {
			keys = append(keys, jwk)
		}
	}

	state.jwksDoc = Document{Keys: keys}
	return state, nil
}

func BuildJWK(kid uuid.UUID, alg enum.KeypairAlgorithm, pub crypto.PublicKey) (JWK, error) {
	if kid == uuid.Nil {
		return JWK{}, fmt.Errorf("%w: empty kid", ErrInvalidKey)
	}
	if !alg.Valid() {
		return JWK{}, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg.String())
	}

	kidStr := kid.String()
	kty := alg.KeyType()
	crv := alg.KeyCurve()

	switch alg {
	case enum.KeypairAlgorithmEdDSA:
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok || len(edPub) != ed25519.PublicKeySize {
			return JWK{}, fmt.Errorf("%w: expected ed25519.PublicKey", ErrInvalidKey)
		}
		return JWK{
			Kty: kty,
			Use: KeyUseSig,
			Alg: alg.String(),
			Kid: kidStr,
			Crv: crv,
			X:   base64.RawURLEncoding.EncodeToString(edPub),
		}, nil

	case enum.KeypairAlgorithmES256:
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || ecPub == nil || ecPub.Curve != elliptic.P256() {
			return JWK{}, fmt.Errorf("%w: expected ECDSA P-256 public key", ErrInvalidKey)
		}
		rawBytes, err := ecPub.Bytes()
		if err != nil {
			return JWK{}, fmt.Errorf("%w: %w", ErrInvalidKey, err)
		}
		coordLen := (ecPub.Curve.Params().BitSize + 7) / 8
		expectedLen := 1 + 2*coordLen
		if len(rawBytes) != expectedLen || rawBytes[0] != 0x04 {
			return JWK{}, fmt.Errorf("%w: invalid uncompressed P-256 point", ErrInvalidKey)
		}
		xBytes := rawBytes[1 : 1+coordLen]
		yBytes := rawBytes[1+coordLen:]
		return JWK{
			Kty: kty,
			Use: KeyUseSig,
			Alg: alg.String(),
			Kid: kidStr,
			Crv: crv,
			X:   base64.RawURLEncoding.EncodeToString(xBytes),
			Y:   base64.RawURLEncoding.EncodeToString(yBytes),
		}, nil

	default:
		return JWK{}, fmt.Errorf("%w: %s", ErrUnsupportedAlg, alg.String())
	}
}
