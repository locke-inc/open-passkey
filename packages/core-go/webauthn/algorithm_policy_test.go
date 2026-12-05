package webauthn

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"os"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"github.com/fxamacker/cbor/v2"
)

func TestStandardMLDSA65KeyEncoding(t *testing.T) {
	pk, _, err := mldsa65.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := pk.MarshalBinary()
	for _, tc := range []struct {
		name    string
		kty     int
		private bool
		valid   bool
	}{
		{"AKP", 7, false, true}, {"legacy", 8, false, false}, {"private", 7, true, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			key := map[int]any{1: tc.kty, 3: -49, -1: pub}
			if tc.private {
				key[-2] = []byte{}
			}
			data, _ := cbor.Marshal(key)
			_, err := decodeMLDSA65PublicKey(data)
			if (err == nil) != tc.valid {
				t.Fatalf("valid=%v, error=%v", tc.valid, err)
			}
		})
	}
}

func TestNoneRegistrationRejectsAmbiguousKey(t *testing.T) {
	key, _ := cbor.Marshal(map[int]any{1: 9, 3: -52, -1: make([]byte, 2017)})
	rpHash := sha256.Sum256([]byte("example.com"))
	auth := append([]byte{}, rpHash[:]...)
	auth = append(auth, 0x41, 0, 0, 0, 0)
	auth = append(auth, make([]byte, 16)...)
	auth = append(auth, 0, 1, 1)
	auth = append(auth, key...)
	att, _ := cbor.Marshal(map[string]any{"fmt": "none", "authData": auth, "attStmt": map[string]any{}})
	_, err := VerifyRegistration(RegistrationInput{RPID: "example.com", ExpectedChallenge: "c", ExpectedOrigin: "https://example.com", ClientDataJSON: testClientDataWithTokenBinding(t, ""), AttestationObject: b64urlStr(att)})
	if err == nil {
		t.Fatal("accepted unsolicited legacy -52 composite registration")
	}
}

func TestNoneRegistrationCanonicalPublicKeys(t *testing.T) {
	var seed [mldsa65.SeedSize]byte
	pk, _ := mldsa65.NewKeyFromSeed(&seed)
	pub, _ := pk.MarshalBinary()
	canonical, _ := cborCTAP2EncMode.Marshal(map[int]any{1: 7, 3: -49, -1: pub})
	legacy, _ := cborCTAP2EncMode.Marshal(map[int]any{1: 8, 3: -49, -1: pub})
	private, _ := cborCTAP2EncMode.Marshal(map[int]any{1: 7, 3: -49, -1: pub, -2: []byte{}})
	optional, _ := cborCTAP2EncMode.Marshal(map[int]any{1: 7, 3: -49, -1: pub, 2: []byte{}})
	overlong := append([]byte{0xa3, 0x01, 0x18, 0x07}, canonical[3:]...)
	reordered := append([]byte{0xa3}, canonical[3:6]...)
	reordered = append(reordered, canonical[1:3]...)
	reordered = append(reordered, canonical[6:]...)
	for _, tc := range []struct {
		name  string
		key   []byte
		valid bool
	}{
		{"standard", canonical, true}, {"legacy", legacy, false},
		{"private", private, false}, {"optional", optional, false},
		{"overlong integer", overlong, false}, {"noncanonical order", reordered, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			rpHash := sha256.Sum256([]byte("example.com"))
			auth := append([]byte{}, rpHash[:]...)
			auth = append(auth, 0x41, 0, 0, 0, 0)
			auth = append(auth, make([]byte, 16)...)
			auth = append(auth, 0, 1, 1)
			auth = append(auth, tc.key...)
			att, _ := cbor.Marshal(map[string]any{"fmt": "none", "authData": auth, "attStmt": map[string]any{}})
			_, err := VerifyRegistration(RegistrationInput{RPID: "example.com", ExpectedChallenge: "c", ExpectedOrigin: "https://example.com", ClientDataJSON: testClientDataWithTokenBinding(t, ""), AttestationObject: b64urlStr(att)})
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && !errors.Is(err, ErrUnsupportedAlg) {
				t.Fatalf("want unsupported key, got %v", err)
			}
		})
	}
}

func TestAuthenticationRequiresExactLegacyProvenance(t *testing.T) {
	load := func(filename string) AuthenticationInput {
		t.Helper()
		raw, err := os.ReadFile("../../../spec/vectors/" + filename)
		if err != nil {
			t.Fatal(err)
		}
		var vf struct {
			Vectors []struct {
				Input map[string]any `json:"input"`
			} `json:"vectors"`
		}
		if err := json.Unmarshal(raw, &vf); err != nil {
			t.Fatal(err)
		}
		input := vf.Vectors[0].Input
		response := input["credential"].(map[string]any)["response"].(map[string]any)
		key, err := base64.RawURLEncoding.DecodeString(input["storedPublicKeyCose"].(string))
		if err != nil {
			t.Fatal(err)
		}
		return AuthenticationInput{
			RPID: input["rpId"].(string), ExpectedOrigin: input["expectedOrigin"].(string),
			ExpectedChallenge: input["expectedChallenge"].(string), StoredPublicKeyCOSE: key,
			ClientDataJSON: response["clientDataJSON"].(string), AuthenticatorData: response["authenticatorData"].(string), Signature: response["signature"].(string),
		}
	}
	standard := load("mldsa65_authentication.json")
	legacy := standard
	legacy.StoredPublicKeyCOSE = append([]byte{}, standard.StoredPublicKeyCOSE...)
	legacy.StoredPublicKeyCOSE[2] = 8
	composite := load("hybrid_authentication.json")
	for _, tc := range []struct {
		name   string
		input  AuthenticationInput
		format LegacyCredentialFormat
		valid  bool
	}{
		{"standard default", standard, "", true},
		{"legacy proven", legacy, LegacyMLDSA65V0, true},
		{"legacy unknown", legacy, "", false},
		{"legacy wrong format", legacy, LegacyCompositeV0, false},
		{"standard tagged legacy", standard, LegacyMLDSA65V0, false},
		{"unknown format", standard, "unknown", false},
		{"composite proven", composite, LegacyCompositeV0, true},
		{"composite unknown", composite, "", false},
		{"composite wrong format", composite, LegacyMLDSA65V0, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			input := tc.input
			input.LegacyCredentialFormat = tc.format
			_, err := VerifyAuthentication(input)
			if tc.valid && err != nil {
				t.Fatal(err)
			}
			if !tc.valid && !errors.Is(err, ErrUnsupportedAlg) {
				t.Fatalf("want unsupported key, got %v", err)
			}
		})
	}
	// Registration canonicalization must not rewrite or invalidate historical key bytes.
	key := standard.StoredPublicKeyCOSE
	standard.StoredPublicKeyCOSE = append([]byte{0xa3}, key[3:6]...)
	standard.StoredPublicKeyCOSE = append(standard.StoredPublicKeyCOSE, key[1:3]...)
	standard.StoredPublicKeyCOSE = append(standard.StoredPublicKeyCOSE, key[6:]...)
	if _, err := VerifyAuthentication(standard); err != nil {
		t.Fatal(err)
	}
}

// Historical migration tags are exact profiles and cannot authorize new algorithms.
func TestMLDSA87HasNoLegacyException(t *testing.T) {
	var seed [mldsa87.SeedSize]byte
	pk, _ := mldsa87.NewKeyFromSeed(&seed)
	pub, _ := pk.MarshalBinary()
	standard, _ := cborCTAP2EncMode.Marshal(map[int]any{1: 7, 3: AlgMLDSA87, -1: pub})
	if err := validateCredentialPublicKey(standard, ""); err != nil {
		t.Fatal(err)
	}
	for _, format := range []LegacyCredentialFormat{LegacyMLDSA65V0, LegacyCompositeV0} {
		if err := validateCredentialPublicKey(standard, format); !errors.Is(err, ErrUnsupportedAlg) {
			t.Fatalf("legacy format %q accepted standard ML-DSA-87: %v", format, err)
		}
	}
}

func TestCredentialAlgorithmMetadata(t *testing.T) {
	for _, alg := range []int{AlgExperimentalMLDSA87ES384, AlgMLDSA87, AlgES384, AlgES256, AlgCompositeMLDSA65ES256} {
		// Header reporting deliberately does not claim a complete or trusted key.
		encoded, _ := cbor.Marshal(map[int]any{1: 7, 3: alg})
		actual, err := CredentialAlgorithm(encoded)
		if err != nil || actual != alg {
			t.Fatalf("algorithm %d: got %d, %v", alg, actual, err)
		}
	}
	for _, malformed := range [][]byte{nil, {0xa1, 1, 7}, {0xa2, 1, 7, 3, 0x61, 0x78}, {0xa3, 1, 7, 3, 0x26, 3, 0x38, 0x31}, {0xa2, 1, 7, 3, 0x26, 0}} {
		if _, err := CredentialAlgorithm(malformed); err == nil {
			t.Fatalf("accepted malformed header %x", malformed)
		}
	}
}
