// Package passkey provides HTTP-level WebAuthn server functionality.
//
// It wraps the core-go webauthn verification library with challenge management,
// credential storage interfaces, and HTTP handlers that implement the full
// registration and authentication ceremonies.
//
// Usage:
//
//	p, _ := passkey.New(passkey.Config{
//	    RPID:          "example.com",
//	    RPDisplayName: "Example",
//	    Origin:        "https://example.com",
//	    ChallengeStore: passkey.NewMemoryChallengeStore(),
//	    CredentialStore: myDBStore,
//	})
//	mux.HandleFunc("POST /passkey/register/begin", p.BeginRegistration)
//	mux.HandleFunc("POST /passkey/register/finish", p.FinishRegistration)
//	mux.HandleFunc("POST /passkey/login/begin", p.BeginAuthentication)
//	mux.HandleFunc("POST /passkey/login/finish", p.FinishAuthentication)
package passkey

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strings"
	"time"

	"github.com/locke-inc/open-passkey/packages/core-go/webauthn"
)

var (
	ErrInvalidConfig      = errors.New("invalid passkey configuration")
	ErrChallengeNotFound  = errors.New("challenge not found or expired")
	ErrUserNotFound       = errors.New("user not found")
	ErrCredentialNotFound = errors.New("credential not found")
)

// Config holds the relying party configuration.
type Config struct {
	// Success callbacks compose verified authentication with an external session backend.
	OnAuthenticated   AuthenticationSuccessHandler
	OnRegistered      RegistrationSuccessHandler
	RPID              string
	RPDisplayName     string
	Origin            string
	AdditionalOrigins []string // additional accepted origins (e.g. multiple app ports in dev)
	ChallengeStore    ChallengeStore
	CredentialStore   CredentialStore
	ChallengeLength   int            // bytes of randomness; default 32
	ChallengeTimeout  time.Duration  // how long a challenge is valid; default 5 minutes
	Session           *SessionConfig // optional; enables stateless session cookies

	// AllowMultipleCredentials controls whether a user can register more than one
	// passkey. When false (default), BeginRegistration returns 409 Conflict if the
	// user already has a credential — suitable for first-time-only registration.
	// When true, existing credentials are returned as excludeCredentials in the
	// registration options (preventing same-authenticator duplicates) but the
	// ceremony is allowed to proceed — suitable for add-device flows.
	AllowMultipleCredentials bool
	// ExperimentalSLHDSA enables the private-use SHA2-128s profile (-65537).
	ExperimentalSLHDSA bool

	// PRFSalt is an optional static 32-byte salt used for the WebAuthn PRF extension.
	// When set, this salt is used for ALL credentials instead of generating random
	// per-credential salts. This enables PRF output during discoverable credential
	// (usernameless) authentication, because the server can include the salt in
	// prf.eval.first without knowing which credential will be selected.
	//
	// Security: The PRF output is HMAC-SHA256(credentialSecret, salt). Since each
	// credential's secret has full 256-bit entropy, a static salt still produces
	// unique, cryptographically strong output per credential.
	//
	// When nil (default), random 32-byte salts are generated per credential and
	// stored on StoredCredential.PRFSalt (requires userId for authentication PRF).
	PRFSalt []byte
}

func (c *Config) applyDefaults() {
	if c.ChallengeLength <= 0 {
		c.ChallengeLength = 32
	}
	if c.ChallengeTimeout <= 0 {
		c.ChallengeTimeout = 5 * time.Minute
	}
}

func (c *Config) validate() error {
	if c.RPID == "" {
		return fmt.Errorf("%w: RPID is required", ErrInvalidConfig)
	}
	if c.Origin == "" {
		return fmt.Errorf("%w: Origin is required", ErrInvalidConfig)
	}
	if c.ChallengeStore == nil {
		return fmt.Errorf("%w: ChallengeStore is required", ErrInvalidConfig)
	}
	if c.CredentialStore == nil {
		return fmt.Errorf("%w: CredentialStore is required", ErrInvalidConfig)
	}
	if strings.Contains(c.RPID, "://") || strings.Contains(c.RPID, "/") || strings.Contains(c.RPID, ":") {
		return fmt.Errorf("%w: RPID must be a bare domain (got %q)", ErrInvalidConfig, c.RPID)
	}
	if !strings.HasPrefix(c.Origin, "https://") && !strings.HasPrefix(c.Origin, "http://") {
		return fmt.Errorf("%w: Origin must start with https:// or http:// (got %q)", ErrInvalidConfig, c.Origin)
	}
	if len(c.PRFSalt) > 0 && len(c.PRFSalt) != 32 {
		return fmt.Errorf("%w: PRFSalt must be exactly 32 bytes (got %d)", ErrInvalidConfig, len(c.PRFSalt))
	}
	return nil
}

// Passkey is the main server-side handler.
type Passkey struct {
	config Config
}

// New creates a Passkey instance with the given configuration.
func New(config Config) (*Passkey, error) {
	config.applyDefaults()
	if err := config.validate(); err != nil {
		return nil, err
	}
	if config.Session != nil {
		config.Session.applyDefaults()
		if err := config.Session.validate(); err != nil {
			return nil, err
		}
	}
	return &Passkey{config: config}, nil
}

// registrationParameters never advertises unassigned draft identifiers.
func (p *Passkey) registrationParameters() []map[string]any {
	algorithms := []int{webauthn.AlgExperimentalMLDSA87ES384, -50}
	if p.config.ExperimentalSLHDSA {
		algorithms = append(algorithms, -65537)
	}
	algorithms = append(algorithms, -35, -257, -7)
	params := make([]map[string]any, 0, len(algorithms))
	for _, alg := range algorithms {
		params = append(params, map[string]any{"type": "public-key", "alg": alg})
	}
	return params
}

// generateChallenge creates a cryptographically random challenge, base64url-encoded.
func (p *Passkey) generateChallenge() (string, error) {
	buf := make([]byte, p.config.ChallengeLength)
	if _, err := rand.Read(buf); err != nil {
		return "", fmt.Errorf("generating challenge: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}

// --- HTTP Handlers ---

// BeginRegistration generates a challenge and returns PublicKeyCredentialCreationOptions.
//
// Expects JSON body: {"userId": "...", "username": "..."}
//
// NOTE: In backendless mode where emails are passed as UserID, the value is base64url-encoded
// and exposed in the unencrypted userHandle field during every authentication ceremony.
// Applications handling sensitive PII should map an opaque UUID to the UserID instead.
func (p *Passkey) BeginRegistration(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID   string `json:"userId"`
		Username string `json:"username"`

		// AuthenticatorSelection mirrors the WebAuthn creation option of the
		// same name. Only UserVerification is honored: when "required", the
		// requirement is persisted alongside the challenge and enforced at
		// FinishRegistration (UV flag must be set).
		AuthenticatorSelection *struct {
			UserVerification string `json:"userVerification"`
		} `json:"authenticatorSelection"`

		// RegistrationToken is reserved for future backend-authorized registration mode.
		// When implemented, the relying party's backend will issue a signed, short-lived
		// token authorizing registration for a specific userId, and the gateway will
		// validate it here instead of relying on session-bound or open registration.
		RegistrationToken string `json:"registrationToken,omitempty"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}
	if req.UserID == "" || req.Username == "" {
		writeError(w, http.StatusBadRequest, "userId is required")
		return
	}

	// Look up existing credentials for excludeCredentials and duplicate check.
	existing, _ := p.config.CredentialStore.GetByUser(req.UserID)

	// When AllowMultipleCredentials is false (default), reject if the user already
	// has a credential — first-come-first-served prevents account squatting in
	// backendless mode. When true (e.g., session-bound add-device flow), skip the
	// check and let excludeCredentials handle same-authenticator deduplication.
	if !p.config.AllowMultipleCredentials && len(existing) > 0 {
		writeError(w, http.StatusConflict, "user already registered")
		return
	}

	challenge, err := p.generateChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}

	// Determine PRF salt: use global static salt if configured, otherwise generate random
	var prfSalt []byte
	if len(p.config.PRFSalt) > 0 {
		prfSalt = p.config.PRFSalt
	} else {
		prfSalt = make([]byte, 32)
		if _, err := rand.Read(prfSalt); err != nil {
			writeError(w, http.StatusInternalServerError, "failed to generate PRF salt")
			return
		}
	}

	// Persist the UV requirement (if any) alongside the challenge so
	// FinishRegistration can enforce it.
	userVerification := ""
	if req.AuthenticatorSelection != nil {
		userVerification = req.AuthenticatorSelection.UserVerification
	}

	// Store challenge + PRF salt together as JSON
	challengeData, _ := json.Marshal(map[string]string{
		"challenge":        challenge,
		"prfSalt":          base64.RawURLEncoding.EncodeToString(prfSalt),
		"userVerification": userVerification,
	})
	if err := p.config.ChallengeStore.Store(req.UserID, string(challengeData), p.config.ChallengeTimeout); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}

	// PublicKeyCredentialCreationOptions (subset relevant to the client)
	options := map[string]any{
		"challenge": challenge,
		"rp": map[string]string{
			"id":   p.config.RPID,
			"name": p.config.RPDisplayName,
		},
		"user": map[string]string{
			"id":          base64.RawURLEncoding.EncodeToString([]byte(req.UserID)),
			"name":        req.Username,
			"displayName": req.Username,
		},
		"pubKeyCredParams": p.registrationParameters(),
		"authenticatorSelection": map[string]any{
			"residentKey":      "preferred",
			"userVerification": orDefault(userVerification, "preferred"),
		},
		"timeout":     p.config.ChallengeTimeout.Milliseconds(),
		"attestation": "none",
		"extensions": map[string]any{
			"prf": map[string]any{
				"eval": map[string]string{
					"first": base64.RawURLEncoding.EncodeToString(prfSalt),
				},
			},
		},
	}

	// excludeCredentials tells the authenticator to refuse if it already holds a
	// credential for this user+rpId — prevents wasting hardware key slots and avoids
	// confusing duplicate entries in the OS credential picker.
	if len(existing) > 0 {
		excludeList := make([]map[string]any, 0, len(existing))
		for _, c := range existing {
			excludeList = append(excludeList, map[string]any{
				"type": "public-key",
				"id":   base64.RawURLEncoding.EncodeToString(c.CredentialID),
			})
		}
		options["excludeCredentials"] = excludeList
	}

	writeJSON(w, http.StatusOK, options)
}

// FinishRegistration verifies a registration response and stores the credential.
// Expects JSON body with userId and the credential from navigator.credentials.create().
func (p *Passkey) FinishRegistration(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID       string `json:"userId"`
		PRFSupported *bool  `json:"prfSupported,omitempty"`
		Credential   struct {
			ID       string `json:"id"`
			RawID    string `json:"rawId"`
			Type     string `json:"type"`
			Response struct {
				ClientDataJSON    string `json:"clientDataJSON"`
				AttestationObject string `json:"attestationObject"`
			} `json:"response"`
		} `json:"credential"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Retrieve and decode the challenge+prfSalt JSON pair
	challengeData, err := p.config.ChallengeStore.Consume(req.UserID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge not found or expired")
		return
	}
	var stored struct {
		Challenge        string `json:"challenge"`
		PRFSalt          string `json:"prfSalt"`
		UserVerification string `json:"userVerification"`
	}
	if err := json.Unmarshal([]byte(challengeData), &stored); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to decode challenge data")
		return
	}

	result, err := webauthn.VerifyRegistration(webauthn.RegistrationInput{
		RPID:                    p.config.RPID,
		ExpectedChallenge:       stored.Challenge,
		ExpectedOrigin:          p.config.Origin,
		AdditionalOrigins:       p.config.AdditionalOrigins,
		ExperimentalSLHDSA:      p.config.ExperimentalSLHDSA,
		ClientDataJSON:          req.Credential.Response.ClientDataJSON,
		AttestationObject:       req.Credential.Response.AttestationObject,
		RequireUserVerification: stored.UserVerification == "required",
	})
	if err != nil {
		log.Printf("registration verification failed: %s", err.Error())
		writeError(w, http.StatusBadRequest, "registration verification failed: "+err.Error())
		return
	}

	prfEnabled := req.PRFSupported != nil && *req.PRFSupported

	cred := StoredCredential{
		CredentialID:   result.CredentialID,
		PublicKeyCOSE:  result.PublicKeyCOSE,
		BackupEligible: &result.BackupEligible,
		BackupState:    &result.BackupState,
		SignCount:      result.SignCount,
		UserID:         req.UserID,
	}

	if prfEnabled {
		prfSaltBytes, err := base64.RawURLEncoding.DecodeString(stored.PRFSalt)
		if err == nil {
			cred.PRFSalt = prfSaltBytes
			cred.PRFSupported = true
		}
	}

	if err := p.config.CredentialStore.Store(cred); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store credential")
		return
	}

	registrationResult := RegistrationResult{Principal: AuthenticatedPrincipal{ID: req.UserID}, CredentialID: base64.RawURLEncoding.EncodeToString(result.CredentialID), PRFSupported: cred.PRFSupported}
	if p.config.OnRegistered != nil {
		if err := p.config.OnRegistered.OnRegistered(r.Context(), registrationResult); err != nil {
			writeError(w, http.StatusInternalServerError, "registration success handler failed")
			return
		}
	}
	// Set session cookie if session is configured (auto-login after registration)
	if p.config.Session != nil {
		token := createSessionToken(req.UserID, p.config.Session)
		w.Header().Set("Set-Cookie", buildSetCookieHeader(token, p.config.Session))
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"credentialId": base64.RawURLEncoding.EncodeToString(result.CredentialID),
		"registered":   true,
		"prfSupported": prfEnabled,
	})
}

// BeginAuthentication generates a challenge and returns PublicKeyCredentialRequestOptions.
// Expects JSON body: {"userId": "..."} (optional — omit for discoverable credentials).
//
// When userId is provided, the response includes PRF salts (extensions.prf.evalByCredential)
// for vault support. When omitted (discoverable flow) and a global PRFSalt is configured,
// the response includes prf.eval.first with the static salt — enabling PRF output for any
// credential the user selects. When omitted and no global PRFSalt is set, PRF output will
// be undefined and vault() will be unavailable on the client.
func (p *Passkey) BeginAuthentication(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID string `json:"userId"`

		// UserVerification mirrors the WebAuthn request option of the same
		// name. When "required", it is persisted alongside the challenge and
		// enforced at FinishAuthentication (UV flag must be set).
		UserVerification string `json:"userVerification"`
	}
	// Body is optional for discoverable credentials
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	_ = json.NewDecoder(r.Body).Decode(&req)

	challenge, err := p.generateChallenge()
	if err != nil {
		writeError(w, http.StatusInternalServerError, "failed to generate challenge")
		return
	}

	// Use a stable key for challenge storage — empty string for discoverable flow
	challengeKey := req.UserID
	if challengeKey == "" {
		challengeKey = challenge // use challenge itself as key for discoverable flow
	}

	// Store the challenge with the UV requirement so FinishAuthentication
	// can enforce it.
	challengeData, _ := json.Marshal(map[string]string{
		"challenge":        challenge,
		"userVerification": req.UserVerification,
	})
	if err := p.config.ChallengeStore.Store(challengeKey, string(challengeData), p.config.ChallengeTimeout); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to store challenge")
		return
	}

	options := map[string]any{
		"challenge":        challenge,
		"rpId":             p.config.RPID,
		"timeout":          p.config.ChallengeTimeout.Milliseconds(),
		"userVerification": orDefault(req.UserVerification, "preferred"),
	}

	// If userId provided, look up allowed credentials and PRF salts.
	// Always include allowCredentials (empty array for unknown users) to prevent user enumeration.
	if req.UserID != "" {
		allowCredentials := []map[string]any{}
		evalByCredential := map[string]map[string]string{}
		hasPRF := false

		creds, err := p.config.CredentialStore.GetByUser(req.UserID)
		if err == nil {
			for _, c := range creds {
				credIDEncoded := base64.RawURLEncoding.EncodeToString(c.CredentialID)
				allowCredentials = append(allowCredentials, map[string]any{
					"type": "public-key",
					"id":   credIDEncoded,
				})
				if c.PRFSupported && len(c.PRFSalt) > 0 {
					evalByCredential[credIDEncoded] = map[string]string{
						"first": base64.RawURLEncoding.EncodeToString(c.PRFSalt),
					}
					hasPRF = true
				}
			}
		}
		options["allowCredentials"] = allowCredentials

		if hasPRF {
			options["extensions"] = map[string]any{
				"prf": map[string]any{
					"evalByCredential": evalByCredential,
				},
			}
		}
	} else if len(p.config.PRFSalt) > 0 {
		// Discoverable credential flow with global static PRF salt.
		// Because the salt is the same for all credentials, we can include it
		// as prf.eval.first without knowing which credential will be selected.
		options["extensions"] = map[string]any{
			"prf": map[string]any{
				"eval": map[string]string{
					"first": base64.RawURLEncoding.EncodeToString(p.config.PRFSalt),
				},
			},
		}
	}

	writeJSON(w, http.StatusOK, options)
}

// FinishAuthentication verifies an authentication response.
// Expects JSON body with userId and the credential from navigator.credentials.get().
func (p *Passkey) FinishAuthentication(w http.ResponseWriter, r *http.Request) {
	var req struct {
		UserID     string `json:"userId"`
		Challenge  string `json:"challenge"`
		Credential struct {
			ID       string `json:"id"`
			RawID    string `json:"rawId"`
			Type     string `json:"type"`
			Response struct {
				ClientDataJSON    string `json:"clientDataJSON"`
				AuthenticatorData string `json:"authenticatorData"`
				Signature         string `json:"signature"`
				UserHandle        string `json:"userHandle,omitempty"`
			} `json:"response"`
		} `json:"credential"`
	}
	r.Body = http.MaxBytesReader(w, r.Body, 128*1024)
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid request body")
		return
	}

	// Discoverable flow: explicit challenge field takes effect when userId is absent.
	// Backward compat: old clients stuff the challenge into userId, which still works.
	lookupKey := req.UserID
	if lookupKey == "" {
		lookupKey = req.Challenge
	}
	if lookupKey == "" {
		writeError(w, http.StatusBadRequest, "challenge not found or expired")
		return
	}

	challengeData, err := p.config.ChallengeStore.Consume(lookupKey)
	if err != nil {
		writeError(w, http.StatusBadRequest, "challenge not found or expired")
		return
	}

	// Challenges stored by BeginAuthentication are JSON
	// {"challenge": ..., "userVerification": ...}. Fall back to treating the
	// value as a raw challenge for entries stored by older versions.
	challenge := challengeData
	requireUV := false
	var storedAuth struct {
		Challenge        string `json:"challenge"`
		UserVerification string `json:"userVerification"`
	}
	if err := json.Unmarshal([]byte(challengeData), &storedAuth); err == nil && storedAuth.Challenge != "" {
		challenge = storedAuth.Challenge
		requireUV = storedAuth.UserVerification == "required"
	}

	credIDBytes, err := base64.RawURLEncoding.DecodeString(req.Credential.ID)
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid credential ID encoding")
		return
	}

	stored, err := p.config.CredentialStore.Get(credIDBytes)
	if err != nil {
		writeError(w, http.StatusBadRequest, "credential not found")
		return
	}

	// For discoverable flow, verify userHandle matches credential owner
	if req.Credential.Response.UserHandle != "" {
		userHandleBytes, err := base64.RawURLEncoding.DecodeString(req.Credential.Response.UserHandle)
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid userHandle encoding")
			return
		}
		if string(userHandleBytes) != stored.UserID {
			writeError(w, http.StatusBadRequest, "userHandle does not match credential owner")
			return
		}
	}

	result, err := webauthn.VerifyAuthentication(webauthn.AuthenticationInput{
		RPID:                    p.config.RPID,
		ExpectedChallenge:       challenge,
		ExpectedOrigin:          p.config.Origin,
		AdditionalOrigins:       p.config.AdditionalOrigins,
		ExperimentalSLHDSA:      p.config.ExperimentalSLHDSA,
		StoredPublicKeyCOSE:     stored.PublicKeyCOSE,
		LegacyCredentialFormat:  stored.LegacyCredentialFormat,
		StoredSignCount:         stored.SignCount,
		ClientDataJSON:          req.Credential.Response.ClientDataJSON,
		AuthenticatorData:       req.Credential.Response.AuthenticatorData,
		Signature:               req.Credential.Response.Signature,
		RequireUserVerification: requireUV,
	})
	if err != nil {
		log.Printf("authentication verification failed: %s", err.Error())
		writeError(w, http.StatusBadRequest, "authentication verification failed: "+err.Error())
		return
	}

	// Backup eligibility is a credential property fixed at enrollment. Check
	// only known enrollment facts; a historical NULL is not evidence of false.
	if stored.BackupEligible != nil && *stored.BackupEligible != result.BackupEligible {
		writeError(w, http.StatusBadRequest, "credential backup eligibility changed")
		return
	}
	stored.BackupState = &result.BackupState
	// Update stored sign count
	stored.SignCount = result.SignCount
	if err := p.config.CredentialStore.Update(stored); err != nil {
		writeError(w, http.StatusInternalServerError, "failed to update credential")
		return
	}

	resp := map[string]any{
		"userId":        stored.UserID,
		"credentialId":  base64.RawURLEncoding.EncodeToString(stored.CredentialID),
		"authenticated": true,
	}
	if stored.PRFSupported {
		resp["prfSupported"] = true
	}

	authenticationResult := AuthenticationResult{Principal: AuthenticatedPrincipal{ID: stored.UserID}, CredentialID: base64.RawURLEncoding.EncodeToString(stored.CredentialID), PRFSupported: stored.PRFSupported}
	if p.config.OnAuthenticated != nil {
		if err := p.config.OnAuthenticated.OnAuthenticated(r.Context(), authenticationResult); err != nil {
			writeError(w, http.StatusInternalServerError, "authentication success handler failed")
			return
		}
	}
	// Set session cookie if session is configured
	if p.config.Session != nil {
		token := createSessionToken(stored.UserID, p.config.Session)
		w.Header().Set("Set-Cookie", buildSetCookieHeader(token, p.config.Session))
	}

	writeJSON(w, http.StatusOK, resp)
}

// GetSession validates a session cookie and returns the authenticated user.
// Returns 200 with {userId, authenticated: true} or 401 on failure.
func (p *Passkey) GetSession(w http.ResponseWriter, r *http.Request) {
	if p.config.Session == nil {
		writeError(w, http.StatusNotFound, "session not enabled")
		return
	}

	cookieHeader := r.Header.Get("Cookie")
	token := parseCookieToken(cookieHeader, p.config.Session)
	if token == "" {
		writeError(w, http.StatusUnauthorized, "no session")
		return
	}

	data, err := validateSessionToken(token, p.config.Session)
	if err != nil {
		msg := "invalid session"
		if errors.Is(err, ErrTokenExpired) {
			msg = "session expired"
		}
		writeError(w, http.StatusUnauthorized, msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"userId":        data.UserID,
		"authenticated": true,
	})
}

// Logout clears the session cookie.
func (p *Passkey) Logout(w http.ResponseWriter, r *http.Request) {
	if p.config.Session != nil {
		w.Header().Set("Set-Cookie", buildClearCookieHeader(p.config.Session))
	}
	writeJSON(w, http.StatusOK, map[string]any{"success": true})
}

// Handler returns an http.Handler with all passkey routes registered.
// Routes are registered without a prefix — use http.StripPrefix if mounting under a path.
func (p *Passkey) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("POST /register/begin", p.BeginRegistration)
	mux.HandleFunc("POST /register/finish", p.FinishRegistration)
	mux.HandleFunc("POST /login/begin", p.BeginAuthentication)
	mux.HandleFunc("POST /login/finish", p.FinishAuthentication)
	if p.config.Session != nil {
		mux.HandleFunc("GET /session", p.GetSession)
		mux.HandleFunc("POST /logout", p.Logout)
	}
	return mux
}

// orDefault returns val, or def when val is empty.
func orDefault(val, def string) string {
	if val != "" {
		return val
	}
	return def
}

// --- HTTP helpers ---

func writeJSON(w http.ResponseWriter, status int, data any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(data)
}

func writeError(w http.ResponseWriter, status int, message string) {
	writeJSON(w, status, map[string]string{"error": message})
}
