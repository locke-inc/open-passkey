package passkey_test

import (
	"encoding/base64"
	"encoding/json"
	"net/http"
	"os"
	"testing"
	"time"

	passkey "github.com/locke-inc/open-passkey/packages/server-go"
)

func TestAlgorithmPolicy(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		for _, family := range []string{"es384", "rsa3072", "rsa2048", "slhdsa128s"} {
			t.Run(family+map[bool]string{false: "-default", true: "-experimental"}[enabled], func(t *testing.T) {
				challenges := passkey.NewMemoryChallengeStore()
				credentials := passkey.NewMemoryCredentialStore()
				p, err := passkey.New(passkey.Config{RPID: "example.com", RPDisplayName: "Example", Origin: "https://example.com",
					ChallengeStore: challenges, CredentialStore: credentials, ExperimentalSLHDSA: enabled})
				if err != nil {
					t.Fatal(err)
				}
				offer := decodeResponse(t, postJSON(p.BeginRegistration, map[string]string{"userId": "new-user", "username": "New User"}))["pubKeyCredParams"].([]any)
				want := []int{-65538, -50, -35, -257, -7}
				if enabled {
					want = []int{-65538, -50, -65537, -35, -257, -7}
				}
				if len(offer) != len(want) {
					t.Fatalf("offer %v", offer)
				}
				for i, alg := range want {
					if offer[i].(map[string]any)["alg"] != float64(alg) {
						t.Fatalf("offer %v", offer)
					}
				}
				load := func(suffix string) map[string]any {
					bytes, err := os.ReadFile("../../spec/vectors/" + family + "_" + suffix + ".json")
					if err != nil {
						t.Fatal(err)
					}
					var file struct {
						Vectors []struct {
							Input map[string]any `json:"input"`
						} `json:"vectors"`
					}
					if err := json.Unmarshal(bytes, &file); err != nil {
						t.Fatal(err)
					}
					return file.Vectors[0].Input
				}
				reg := load("registration")
				storedChallenge, _ := json.Marshal(map[string]any{"challenge": reg["expectedChallenge"], "prfSalt": base64.RawURLEncoding.EncodeToString(make([]byte, 32))})
				if err := challenges.Store("fixture-user", string(storedChallenge), 5*time.Minute); err != nil {
					t.Fatal(err)
				}
				w := postJSON(p.FinishRegistration, map[string]any{"userId": "fixture-user", "credential": reg["credential"], "experimentalSlhDsa": true})
				allowed := family != "slhdsa128s" || enabled
				if (w.Code == http.StatusOK) != allowed {
					t.Fatalf("registration status %d: %s", w.Code, w.Body.String())
				}
				auth := load("authentication")
				c := auth["credential"].(map[string]any)
				id, _ := base64.RawURLEncoding.DecodeString(c["id"].(string))
				key, _ := base64.RawURLEncoding.DecodeString(auth["storedPublicKeyCose"].(string))
				if err := credentials.Store(passkey.StoredCredential{CredentialID: id, PublicKeyCOSE: key, UserID: "fixture-user"}); err != nil {
					t.Fatal(err)
				}
				if err := challenges.Store("fixture-user", auth["expectedChallenge"].(string), 5*time.Minute); err != nil {
					t.Fatal(err)
				}
				w = postJSON(p.FinishAuthentication, map[string]any{"userId": "fixture-user", "credential": c, "experimentalSlhDsa": true})
				if (w.Code == http.StatusOK) != allowed {
					t.Fatalf("authentication status %d: %s", w.Code, w.Body.String())
				}
			})
		}
	}
}
