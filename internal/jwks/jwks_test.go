package jwks

import (
	"bcdlps/ykw/internal/enum"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"sync"
	"testing"

	"github.com/google/uuid"
)

func TestBuildJWK(t *testing.T) {
	kidEd := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445566")
	kidEC := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445577")

	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	ecPriv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	rawEC, err := ecPriv.PublicKey.Bytes()
	if err != nil {
		t.Fatalf("ecPriv.PublicKey.Bytes: %v", err)
	}
	wantECX := base64.RawURLEncoding.EncodeToString(rawEC[1:33])
	wantECY := base64.RawURLEncoding.EncodeToString(rawEC[33:65])

	gotEdJWK, err := BuildJWK(kidEd, enum.KeypairAlgorithmEdDSA, edPub)
	if err != nil {
		t.Fatalf("BuildJWK(EdDSA): %v", err)
	}
	if gotEdJWK.Kty != "OKP" || gotEdJWK.Crv != "Ed25519" || gotEdJWK.Alg != "EdDSA" || gotEdJWK.Use != KeyUseSig || gotEdJWK.Kid != kidEd.String() {
		t.Fatalf("unexpected EdDSA JWK metadata: %+v", gotEdJWK)
	}
	if gotEdJWK.X != base64.RawURLEncoding.EncodeToString(edPub) || gotEdJWK.Y != "" {
		t.Fatalf("unexpected EdDSA JWK coordinates: %+v", gotEdJWK)
	}

	gotECJWK, err := BuildJWK(kidEC, enum.KeypairAlgorithmES256, &ecPriv.PublicKey)
	if err != nil {
		t.Fatalf("BuildJWK(ES256): %v", err)
	}
	if gotECJWK.Kty != "EC" || gotECJWK.Crv != "P-256" || gotECJWK.Alg != "ES256" || gotECJWK.Use != KeyUseSig || gotECJWK.Kid != kidEC.String() {
		t.Fatalf("unexpected ES256 JWK metadata: %+v", gotECJWK)
	}
	if gotECJWK.X != wantECX || gotECJWK.Y != wantECY {
		t.Fatalf("unexpected ES256 JWK coordinates: got (%s, %s), want (%s, %s)", gotECJWK.X, gotECJWK.Y, wantECX, wantECY)
	}

	if _, err := BuildJWK(kidEd, enum.KeypairAlgorithm(99), edPub); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("BuildJWK(unsupported alg) error = %v, want %v", err, ErrUnsupportedAlg)
	}
	if _, err := BuildJWK(kidEd, enum.KeypairAlgorithmEdDSA, &ecPriv.PublicKey); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("BuildJWK(mismatched key) error = %v, want %v", err, ErrInvalidKey)
	}
	if _, err := BuildJWK(uuid.Nil, enum.KeypairAlgorithmEdDSA, edPub); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("BuildJWK(empty kid) error = %v, want %v", err, ErrInvalidKey)
	}
}

func TestManagerMultiGraceWithoutActive(t *testing.T) {
	kidGrace1 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445591")
	kidGrace2 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445592")
	kidRetired := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445593")

	edPub1, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ecPriv2, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	edPub3, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	mgr, err := NewManager([]KeyRecord{
		{
			AppID:     2001,
			Kid:       kidGrace1,
			Alg:       enum.KeypairAlgorithmEdDSA,
			Status:    enum.KeypairStatusGrace,
			PublicKey: edPub1,
		},
		{
			AppID:     2001,
			Kid:       kidGrace2,
			Alg:       enum.KeypairAlgorithmES256,
			Status:    enum.KeypairStatusGrace,
			PublicKey: &ecPriv2.PublicKey,
		},
		{
			AppID:     2001,
			Kid:       kidRetired,
			Alg:       enum.KeypairAlgorithmEdDSA,
			Status:    enum.KeypairStatusRetired,
			PublicKey: edPub3,
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	if _, err := mgr.ActiveSigner(2001); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("ActiveSigner(2001) error = %v, want %v", err, ErrNoActiveKey)
	}

	doc, err := mgr.Document(2001)
	if err != nil {
		t.Fatalf("Document(2001): %v", err)
	}
	if len(doc.Keys) != 2 {
		t.Fatalf("Document(2001) key count = %d, want 2", len(doc.Keys))
	}

	pub1, err := mgr.LookupPublicKey(2001, kidGrace1, enum.KeypairAlgorithmEdDSA)
	if err != nil {
		t.Fatalf("LookupPublicKey(kidGrace1): %v", err)
	}
	if !pub1.(ed25519.PublicKey).Equal(edPub1) {
		t.Fatalf("LookupPublicKey(kidGrace1) returned unexpected public key")
	}

	pub2, err := mgr.LookupPublicKey(2001, kidGrace2, enum.KeypairAlgorithmES256)
	if err != nil {
		t.Fatalf("LookupPublicKey(kidGrace2): %v", err)
	}
	if !pub2.(*ecdsa.PublicKey).Equal(&ecPriv2.PublicKey) {
		t.Fatalf("LookupPublicKey(kidGrace2) returned unexpected public key")
	}

	if _, err := mgr.LookupPublicKey(2001, kidRetired, enum.KeypairAlgorithmEdDSA); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("LookupPublicKey(kidRetired) error = %v, want %v", err, ErrKeyNotFound)
	}
}

func TestManagerMultiAppAndLifecycle(t *testing.T) {
	kidAActive := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445501")
	kidAGrace := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445502")
	kidARetired := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445503")
	kidAActiveV2 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445504")
	kidBActive := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445505")
	kidCGraceOnly := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445506")

	edPubA, edPrivA, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	edPubAGrace, edPrivAGrace, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_, edPrivARetired, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	ecPrivB, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("ecdsa.GenerateKey: %v", err)
	}
	edPubC, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	mgr, err := NewManager([]KeyRecord{
		{
			AppID:      1001,
			Kid:        kidAActive,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusActive,
			PublicKey:  edPubA,
			PrivateKey: edPrivA,
		},
		{
			AppID:      1001,
			Kid:        kidAGrace,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusGrace,
			PrivateKey: edPrivAGrace,
		},
		{
			AppID:      1001,
			Kid:        kidARetired,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusRetired,
			PrivateKey: edPrivARetired,
		},
		{
			AppID:      1002,
			Kid:        kidBActive,
			Alg:        enum.KeypairAlgorithmES256,
			Status:     enum.KeypairStatusActive,
			PrivateKey: ecPrivB,
		},
		{
			AppID:     1003,
			Kid:       kidCGraceOnly,
			Alg:       enum.KeypairAlgorithmEdDSA,
			Status:    enum.KeypairStatusGrace,
			PublicKey: edPubC,
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	signerA, err := mgr.ActiveSigner(1001)
	if err != nil {
		t.Fatalf("ActiveSigner(1001): %v", err)
	}
	if signerA.Kid != kidAActive {
		t.Fatalf("ActiveSigner(1001).Kid = %s, want %s", signerA.Kid, kidAActive)
	}

	if _, err := mgr.ActiveSigner(1003); !errors.Is(err, ErrNoActiveKey) {
		t.Fatalf("ActiveSigner(1003) error = %v, want %v", err, ErrNoActiveKey)
	}

	docA, err := mgr.Document(1001)
	if err != nil {
		t.Fatalf("Document(1001): %v", err)
	}
	if len(docA.Keys) != 2 {
		t.Fatalf("Document(1001) key count = %d, want 2", len(docA.Keys))
	}
	retiredStr := kidARetired.String()
	for _, k := range docA.Keys {
		if k.Kid == retiredStr {
			t.Fatalf("retired key must not appear in JWKS document")
		}
		if k.Use != KeyUseSig {
			t.Fatalf("Document(1001) key Use = %q, want %q", k.Use, KeyUseSig)
		}
	}

	pubGrace, err := mgr.LookupPublicKey(1001, kidAGrace, enum.KeypairAlgorithmEdDSA)
	if err != nil {
		t.Fatalf("LookupPublicKey(grace): %v", err)
	}
	if !pubGrace.(ed25519.PublicKey).Equal(edPubAGrace) {
		t.Fatalf("LookupPublicKey(grace) returned unexpected public key")
	}

	if _, err := mgr.LookupPublicKey(1001, kidARetired, enum.KeypairAlgorithmEdDSA); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("LookupPublicKey(retired) error = %v, want %v", err, ErrKeyNotFound)
	}
	if _, err := mgr.LookupPublicKey(1001, kidAActive, enum.KeypairAlgorithmES256); !errors.Is(err, ErrUnsupportedAlg) {
		t.Fatalf("LookupPublicKey(wrong alg) error = %v, want %v", err, ErrUnsupportedAlg)
	}

	if err := mgr.Reload([]KeyRecord{
		{
			AppID:      1001,
			Kid:        kidAActiveV2,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusActive,
			PrivateKey: edPrivAGrace,
		},
	}); err != nil {
		t.Fatalf("Reload: %v", err)
	}

	signerAAfterReload, err := mgr.ActiveSigner(1001)
	if err != nil {
		t.Fatalf("ActiveSigner(1001) after reload: %v", err)
	}
	if signerAAfterReload.Kid != kidAActiveV2 {
		t.Fatalf("ActiveSigner(1001).Kid after reload = %s, want %s", signerAAfterReload.Kid, kidAActiveV2)
	}
	if _, err := mgr.Document(1002); !errors.Is(err, ErrKeyNotFound) {
		t.Fatalf("Document(1002) after reload error = %v, want %v", err, ErrKeyNotFound)
	}
}

func TestManagerValidationErrors(t *testing.T) {
	kid1 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445511")
	kid2 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445522")

	_, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	if _, err := NewManager([]KeyRecord{
		{
			AppID:      1001,
			Kid:        kid1,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusActive,
			PrivateKey: priv1,
		},
		{
			AppID:      1001,
			Kid:        kid2,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusActive,
			PrivateKey: priv2,
		},
	}); !errors.Is(err, ErrMultipleActiveKeys) {
		t.Fatalf("NewManager(multiple active) error = %v, want %v", err, ErrMultipleActiveKeys)
	}

	if _, err := NewManager([]KeyRecord{
		{
			AppID:  1001,
			Kid:    kid1,
			Alg:    enum.KeypairAlgorithmEdDSA,
			Status: enum.KeypairStatusActive,
		},
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewManager(active without private key) error = %v, want %v", err, ErrInvalidKey)
	}

	if _, err := NewManager([]KeyRecord{
		{
			AppID:  0,
			Kid:    kid1,
			Alg:    enum.KeypairAlgorithmEdDSA,
			Status: enum.KeypairStatusGrace,
		},
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewManager(zero app_id) error = %v, want %v", err, ErrInvalidKey)
	}

	if _, err := NewManager([]KeyRecord{
		{
			AppID:  1001,
			Kid:    uuid.Nil,
			Alg:    enum.KeypairAlgorithmEdDSA,
			Status: enum.KeypairStatusGrace,
		},
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewManager(empty kid) error = %v, want %v", err, ErrInvalidKey)
	}

	if _, err := NewManager([]KeyRecord{
		{
			AppID:  1001,
			Kid:    kid1,
			Alg:    enum.KeypairAlgorithmEdDSA,
			Status: enum.KeypairStatus(99),
		},
	}); !errors.Is(err, ErrInvalidKey) {
		t.Fatalf("NewManager(invalid status) error = %v, want %v", err, ErrInvalidKey)
	}
}

func TestManagerConcurrentReadAndReload(t *testing.T) {
	kid1 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445581")
	kid2 := uuid.MustParse("0194f0a1-b2c3-7d8e-9f00-112233445582")

	_, priv1, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}
	_, priv2, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("ed25519.GenerateKey: %v", err)
	}

	mgr, err := NewManager([]KeyRecord{
		{
			AppID:      1001,
			Kid:        kid1,
			Alg:        enum.KeypairAlgorithmEdDSA,
			Status:     enum.KeypairStatusActive,
			PrivateKey: priv1,
		},
	})
	if err != nil {
		t.Fatalf("NewManager: %v", err)
	}

	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 50; j++ {
				_, _ = mgr.ActiveSigner(1001)
				_, _ = mgr.Document(1001)
			}
		}()
	}

	wg.Add(1)
	go func() {
		defer wg.Done()
		for j := 0; j < 20; j++ {
			kid := kid1
			priv := priv1
			if j%2 == 1 {
				kid = kid2
				priv = priv2
			}
			if err := mgr.Reload([]KeyRecord{
				{
					AppID:      1001,
					Kid:        kid,
					Alg:        enum.KeypairAlgorithmEdDSA,
					Status:     enum.KeypairStatusActive,
					PrivateKey: priv,
				},
			}); err != nil {
				t.Errorf("Reload: %v", err)
			}
		}
	}()

	wg.Wait()
}
