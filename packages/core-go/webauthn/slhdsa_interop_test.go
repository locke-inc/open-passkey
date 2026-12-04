package webauthn_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"testing"

	"github.com/cloudflare/circl/sign/slhdsa"
)

// Independent implementations must agree on FIPS 205 pure-mode framing, key
// generation and deterministic signatures, not merely verify their own output.
func TestExperimentalSLHDSANobleCIRCLInterop(t *testing.T) {
	vector := loadVectors(t, "slhdsa128s_authentication.json").Vectors[0]
	if vector.Name != "valid_slhdsa128s_authentication" {
		t.Fatal("unexpected independent fixture order")
	}
	decode := func(encoded string) []byte {
		t.Helper()
		data, err := base64.RawURLEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatal(err)
		}
		return data
	}
	seed := make([]byte, 48)
	for i := range seed {
		seed[i] = byte(i)
	}
	// GenerateKey reads SK.seed || SK.prf || PK.seed directly, matching FIPS
	// 205/Noble. CIRCL Scheme.DeriveKey has a different seed-expansion contract.
	pub, priv, err := slhdsa.GenerateKey(bytes.NewReader(seed), slhdsa.SHA2_128s)
	if err != nil {
		t.Fatal(err)
	}
	encodedPublicKey, err := pub.MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}
	wantCOSE := append([]byte{0xa3, 1, 7, 3, 0x3a, 0, 1, 0, 0, 0x20, 0x58, 0x20}, encodedPublicKey...)
	if !bytes.Equal(wantCOSE, decode(vector.Input["storedPublicKeyCose"].(string))) {
		t.Fatal("CIRCL key/canonical private-use AKP encoding differs from independent Noble fixture")
	}
	response := vector.Input["credential"].(map[string]any)["response"].(map[string]any)
	authData := decode(response["authenticatorData"].(string))
	clientHash := sha256.Sum256(decode(response["clientDataJSON"].(string)))
	message := append(authData, clientHash[:]...)
	sig, err := slhdsa.SignDeterministic(&priv, slhdsa.NewMessage(message), nil)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(sig, decode(response["signature"].(string))) {
		t.Fatal("CIRCL pure empty-context signature differs from independent Noble fixture")
	}
}
