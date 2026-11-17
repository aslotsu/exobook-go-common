package authz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

// Signs real ES256 tokens against a stub JWKS endpoint. Supabase signs user
// access tokens this way, so anything less than an end-to-end sign-and-verify
// would not have caught the HS256-only check that made this necessary.

func newSigningKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return key, "test-kid-1"
}

func jwksServer(t *testing.T, key *ecdsa.PrivateKey, kid string) *httptest.Server {
	t.Helper()
	pad := func(b []byte) string {
		// P-256 coordinates are fixed-width; a short big.Int must be left-padded
		// or the key decodes to a different point.
		out := make([]byte, 32)
		copy(out[32-len(b):], b)
		return base64.RawURLEncoding.EncodeToString(out)
	}
	doc := jwksDocument{Keys: []jwksKey{{
		Kty: "EC", Alg: "ES256", Use: "sig", Kid: kid, Crv: "P-256",
		X: pad(key.PublicKey.X.Bytes()), Y: pad(key.PublicKey.Y.Bytes()),
	}}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(doc)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func signES256(t *testing.T, key *ecdsa.PrivateKey, kid, subject string, exp int64) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	header := enc(map[string]string{"alg": "ES256", "typ": "JWT", "kid": kid})
	payload := enc(map[string]any{"sub": subject, "exp": exp, "aud": "authenticated"})
	signingInput := header + "." + payload

	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func useJWKS(t *testing.T, url string) {
	t.Helper()
	t.Setenv("AUTH_JWKS_URL", url)
	resetJWKSCacheForTest()
	t.Cleanup(resetJWKSCacheForTest)
}

func TestES256TokenIsAcceptedAgainstPublishedKeys(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	token := signES256(t, key, kid, "user-42", time.Now().Add(time.Hour).Unix())
	subject, err := validateBearerToken(token, "")
	if err != nil {
		t.Fatalf("valid ES256 token rejected: %v", err)
	}
	if subject != "user-42" {
		t.Fatalf("subject = %q, want user-42", subject)
	}
}

// The whole point of verification: a token signed by anyone else must fail,
// even though it is well-formed and names a kid we know.
func TestES256TokenSignedByAnotherKeyIsRejected(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	attacker, _ := newSigningKey(t)
	token := signES256(t, attacker, kid, "victim", time.Now().Add(time.Hour).Unix())
	if _, err := validateBearerToken(token, ""); err == nil {
		t.Fatal("token signed by a foreign key was accepted")
	}
}

func TestES256TokenWithUnknownKidIsRejected(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	token := signES256(t, key, "some-other-kid", "user-42", time.Now().Add(time.Hour).Unix())
	if _, err := validateBearerToken(token, ""); err == nil {
		t.Fatal("token naming an unpublished kid was accepted")
	}
}

func TestExpiredES256TokenIsRejected(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	token := signES256(t, key, kid, "user-42", time.Now().Add(-time.Minute).Unix())
	if _, err := validateBearerToken(token, ""); err == nil {
		t.Fatal("expired token was accepted")
	}
}

// `alg: none` is the classic JWT forgery — a token that names an algorithm the
// verifier treats as "skip the signature".
func TestAlgNoneIsRejected(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	token := fmt.Sprintf("%s.%s.",
		enc(map[string]string{"alg": "none", "typ": "JWT"}),
		enc(map[string]any{"sub": "victim", "exp": time.Now().Add(time.Hour).Unix()}))
	if _, err := validateBearerToken(token, ""); err == nil {
		t.Fatal("alg:none token was accepted")
	}
}

// Signing keys rotate on the order of months; a JWKS endpoint that is briefly
// unreachable must not sign every user out.
func TestCachedKeysSurviveAJWKSOutage(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	token := signES256(t, key, kid, "user-42", time.Now().Add(time.Hour).Unix())
	if _, err := validateBearerToken(token, ""); err != nil {
		t.Fatalf("warm-up failed: %v", err)
	}

	srv.Close() // endpoint now dead, cache still warm
	if _, err := validateBearerToken(token, ""); err != nil {
		t.Fatalf("cached key was discarded during an outage: %v", err)
	}
}

// HS256 must keep working: the legacy API keys are signed that way, and some
// deployments may still be configured with a shared secret.
func TestHS256StillVerifiesAlongsideES256(t *testing.T) {
	key, kid := newSigningKey(t)
	srv := jwksServer(t, key, kid)
	useJWKS(t, srv.URL)

	secret := "shared-secret"
	enc := func(v any) string {
		b, _ := json.Marshal(v)
		return base64.RawURLEncoding.EncodeToString(b)
	}
	header := enc(map[string]string{"alg": "HS256", "typ": "JWT"})
	payload := enc(map[string]any{"sub": "hs-user", "exp": time.Now().Add(time.Hour).Unix(), "aud": "authenticated"})
	mac := hmacSHA256(secret, header+"."+payload)
	token := header + "." + payload + "." + base64.RawURLEncoding.EncodeToString(mac)

	subject, err := validateBearerToken(token, secret)
	if err != nil {
		t.Fatalf("HS256 token rejected: %v", err)
	}
	if subject != "hs-user" {
		t.Fatalf("subject = %q, want hs-user", subject)
	}
}

// A JWKS URL alone must switch verification on and header trust off — those two
// moving together is what prevents both a lockout and a spoofable deployment.
func TestJWKSAloneEnablesVerificationAndDisablesHeaderTrust(t *testing.T) {
	t.Setenv("AUTH_JWKS_URL", "https://example.test/jwks")
	t.Setenv("AUTH_JWT_HMAC_SECRET", "")
	t.Setenv("SUPABASE_JWT_SECRET", "")
	t.Setenv("JWT_SECRET", "")
	t.Setenv("AUTH_TRUST_USER_HEADER", "")
	t.Setenv("AUTH_TRUST_IDENTITY_HEADER", "")

	if !BearerTokenValidationEnabled() {
		t.Fatal("a configured JWKS endpoint should enable bearer validation")
	}
	if TrustForwardedIdentityHeader() {
		t.Fatal("the forwarded identity header must not be trusted once tokens can be verified")
	}
}

func TestJWKSEndpointIsDerivedFromConfigNotFromTheToken(t *testing.T) {
	t.Setenv("AUTH_JWKS_URL", "")
	t.Setenv("SUPABASE_URL", "https://proj.supabase.co/")
	if got, want := jwksEndpoint(), "https://proj.supabase.co/auth/v1/.well-known/jwks.json"; got != want {
		t.Fatalf("endpoint = %q, want %q", got, want)
	}

	t.Setenv("AUTH_JWKS_URL", "https://explicit.test/keys")
	if got := jwksEndpoint(); got != "https://explicit.test/keys" {
		t.Fatalf("explicit AUTH_JWKS_URL should win, got %q", got)
	}
}

func hmacSHA256(secret, input string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(input))
	return mac.Sum(nil)
}
