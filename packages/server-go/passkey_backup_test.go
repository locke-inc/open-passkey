package passkey_test

import (
	"encoding/base64"
	"net/http"
	"testing"

	passkey "github.com/locke-inc/open-passkey/packages/server-go"
)

func TestVerifiedBackupFlags(t *testing.T) {
	for _, enrollmentFlags := range []byte{0, 0x08, 0x18} {
		t.Run(string(rune('A'+enrollmentFlags)), func(t *testing.T) {
			store := passkey.NewMemoryCredentialStore()
			p, err := passkey.New(passkey.Config{RPID: "example.com", Origin: "https://example.com", ChallengeStore: passkey.NewMemoryChallengeStore(), CredentialStore: store})
			if err != nil {
				t.Fatal(err)
			}
			key := mustP256Key(t)
			ch := uvBeginReg(t, p, "backup-user", "")
			id, cd, ao := uvRegCeremony(t, key, ch, false, enrollmentFlags)
			// Untrusted annotations and flags are ignored; verified authenticator data wins.
			w := postJSON(p.FinishRegistration, map[string]any{"userId": "backup-user", "backupEligible": enrollmentFlags == 0, "legacyCredentialFormat": "open-passkey-composite-v0", "credential": map[string]any{"id": id, "type": "public-key", "response": map[string]string{"clientDataJSON": cd, "attestationObject": ao}}})
			if w.Code != http.StatusOK {
				t.Fatalf("registration: %d %s", w.Code, w.Body.String())
			}
			idBytes, _ := base64.RawURLEncoding.DecodeString(id)
			original, _ := store.Get(idBytes)
			if original.BackupEligible == nil || *original.BackupEligible != (enrollmentFlags&8 != 0) || original.BackupState == nil || *original.BackupState != (enrollmentFlags&16 != 0) || original.LegacyCredentialFormat != "" {
				t.Fatalf("wrong enrollment facts: %+v", original)
			}
			auth := func(flags byte, count uint32, corrupt bool) int {
				w := postJSON(p.BeginAuthentication, map[string]string{"userId": "backup-user"})
				challenge := decodeResponse(t, w)["challenge"].(string)
				cd, ad, sig := uvAuthCeremony(t, key, challenge, false, count, flags)
				if corrupt {
					sig = b64u(make([]byte, 64))
				}
				w = postJSON(p.FinishAuthentication, map[string]any{"userId": "backup-user", "backupEligible": true, "credential": map[string]any{"id": id, "type": "public-key", "response": map[string]string{"clientDataJSON": cd, "authenticatorData": ad, "signature": sig}}})
				return w.Code
			}
			validFlags := enrollmentFlags ^ (enrollmentFlags & 16)
			if enrollmentFlags&8 != 0 {
				validFlags = 0x18
			}
			if auth(validFlags, 1, true) != http.StatusBadRequest {
				t.Fatal("invalid signature accepted")
			}
			unchanged, _ := store.Get(idBytes)
			if unchanged.SignCount != 0 || *unchanged.BackupState != *original.BackupState {
				t.Fatal("invalid signature changed stored facts")
			}
			if auth(validFlags, 1, false) != http.StatusOK {
				t.Fatal("same BE with changed BS rejected")
			}
			stored, _ := store.Get(idBytes)
			if stored.SignCount != 1 || *stored.BackupState != (validFlags&16 != 0) {
				t.Fatal("verified BS not persisted")
			}
			changedBE := byte(8)
			if enrollmentFlags&8 != 0 {
				changedBE = 0
			}
			if auth(changedBE, 2, false) != http.StatusBadRequest {
				t.Fatal("changed enrollment BE accepted")
			}
			stored, _ = store.Get(idBytes)
			if stored.SignCount != 1 {
				t.Fatal("rejected BE change updated counter")
			}
			// Historical unknowns remain unknown even after a verified assertion.
			stored.BackupEligible = nil
			if err := store.Update(stored); err != nil {
				t.Fatal(err)
			}
			if auth(0x18, 2, false) != http.StatusOK {
				t.Fatal("historical unknown treated as false")
			}
			stored, _ = store.Get(idBytes)
			if stored.BackupEligible != nil || stored.BackupState == nil || !*stored.BackupState {
				t.Fatal("historical unknown silently backfilled")
			}
		})
	}
}
