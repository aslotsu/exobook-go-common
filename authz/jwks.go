package authz

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"os"
	"strings"
	"sync"
	"time"
)

// Asymmetric (ES256) bearer-token verification.
//
// Supabase signs user access tokens with an ES256 key published at the
// project's JWKS endpoint; only the legacy API keys are HS256. A verifier that
// accepts HS256 alone rejects every real user token, so enabling bearer
// validation without this would 401 every request.
//
// The JWKS URL is read from configuration and NEVER derived from the token's
// own `iss` claim. Deriving it from the token would let an attacker present a
// token issued by a project they control, point verification at their own
// JWKS, and have it verify perfectly.

const (
	// jwksRefreshInterval is the routine re-fetch cadence. Supabase signing keys
	// rotate rarely, so this is about eventually noticing a rotation, not about
	// staying current to the second.
	jwksRefreshInterval = 10 * time.Minute

	// jwksMissRetryInterval throttles the out-of-band fetch triggered by a token
	// whose `kid` is unknown. Without it, tokens signed by a key we will never
	// have — including forged ones — would each cause a fetch.
	jwksMissRetryInterval = time.Minute

	jwksRequestTimeout = 5 * time.Second
)

// jwksEndpoint resolves where to fetch signing keys from.
//
// AUTH_JWKS_URL wins. Otherwise it is derived from SUPABASE_URL, which the
// services already hold, because that value is trusted configuration — unlike
// anything inside the token.
func jwksEndpoint() string {
	if explicit := strings.TrimSpace(os.Getenv("AUTH_JWKS_URL")); explicit != "" {
		return explicit
	}
	base := strings.TrimRight(strings.TrimSpace(os.Getenv("SUPABASE_URL")), "/")
	if base == "" {
		return ""
	}
	return base + "/auth/v1/.well-known/jwks.json"
}

type jwksKey struct {
	Kty string `json:"kty"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwksDocument struct {
	Keys []jwksKey `json:"keys"`
}

type jwksStore struct {
	mu          sync.RWMutex
	keys        map[string]*ecdsa.PublicKey
	fetchedAt   time.Time
	lastAttempt time.Time
	endpoint    string
}

var keyStore = &jwksStore{keys: map[string]*ecdsa.PublicKey{}}

// httpClient is a package var so tests can point it at a stub server.
var jwksHTTPClient = &http.Client{Timeout: jwksRequestTimeout}

// publicKeyForKID returns the ES256 key with the given id, fetching the JWKS if
// the cache is empty, stale, or does not contain that id.
//
// On a fetch failure it deliberately keeps serving cached keys rather than
// failing closed. Signing keys change on the order of months; a JWKS endpoint
// blip lasting minutes should not sign every user out.
func publicKeyForKID(kid string) (*ecdsa.PublicKey, bool) {
	endpoint := jwksEndpoint()
	if endpoint == "" || kid == "" {
		return nil, false
	}

	keyStore.mu.RLock()
	key, found := keyStore.keys[kid]
	fresh := time.Since(keyStore.fetchedAt) < jwksRefreshInterval
	sameEndpoint := keyStore.endpoint == endpoint
	keyStore.mu.RUnlock()

	if found && fresh && sameEndpoint {
		return key, true
	}

	keyStore.refresh(endpoint, found && sameEndpoint)

	keyStore.mu.RLock()
	defer keyStore.mu.RUnlock()
	key, found = keyStore.keys[kid]
	return key, found
}

// refresh re-fetches the JWKS. haveCachedKey suppresses the throttle bypass:
// when the key is already known and we are only refreshing on age, a failure is
// harmless, but when the key is unknown we want to try promptly — once.
func (s *jwksStore) refresh(endpoint string, haveCachedKey bool) {
	s.mu.Lock()
	if !haveCachedKey && time.Since(s.lastAttempt) < jwksMissRetryInterval && s.endpoint == endpoint {
		s.mu.Unlock()
		return
	}
	s.lastAttempt = time.Now()
	s.mu.Unlock()

	resp, err := jwksHTTPClient.Get(endpoint)
	if err != nil {
		return // keep whatever is cached
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return
	}

	var doc jwksDocument
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return
	}

	parsed := make(map[string]*ecdsa.PublicKey, len(doc.Keys))
	for _, k := range doc.Keys {
		if pub, ok := k.ecdsaPublicKey(); ok {
			parsed[k.Kid] = pub
		}
	}
	if len(parsed) == 0 {
		// An empty or unparseable document is more likely a bad response than a
		// project with no keys; do not discard a working cache over it.
		return
	}

	s.mu.Lock()
	s.keys = parsed
	s.fetchedAt = time.Now()
	s.endpoint = endpoint
	s.mu.Unlock()
}

func (k jwksKey) ecdsaPublicKey() (*ecdsa.PublicKey, bool) {
	if k.Kty != "EC" || k.Crv != "P-256" || k.Kid == "" {
		return nil, false
	}
	if k.Use != "" && k.Use != "sig" {
		return nil, false
	}
	if k.Alg != "" && !strings.EqualFold(k.Alg, "ES256") {
		return nil, false
	}

	x, err := base64.RawURLEncoding.DecodeString(k.X)
	if err != nil {
		return nil, false
	}
	y, err := base64.RawURLEncoding.DecodeString(k.Y)
	if err != nil {
		return nil, false
	}

	return &ecdsa.PublicKey{
		Curve: elliptic.P256(),
		X:     new(big.Int).SetBytes(x),
		Y:     new(big.Int).SetBytes(y),
	}, true
}

// verifyES256 checks a JWS ES256 signature over signingInput.
//
// JWS carries the signature as the raw concatenation r||s, 32 bytes each — not
// the ASN.1 DER encoding that crypto/ecdsa's own Sign/Verify helpers emit, so
// the halves are split by hand.
func verifyES256(signingInput, signature []byte, kid string) bool {
	if len(signature) != 64 {
		return false
	}
	pub, ok := publicKeyForKID(kid)
	if !ok {
		return false
	}

	digest := sha256.Sum256(signingInput)
	r := new(big.Int).SetBytes(signature[:32])
	s := new(big.Int).SetBytes(signature[32:])
	return ecdsa.Verify(pub, digest[:], r, s)
}

// resetJWKSCacheForTest clears cached state between tests.
func resetJWKSCacheForTest() {
	keyStore.mu.Lock()
	keyStore.keys = map[string]*ecdsa.PublicKey{}
	keyStore.fetchedAt = time.Time{}
	keyStore.lastAttempt = time.Time{}
	keyStore.endpoint = ""
	keyStore.mu.Unlock()
}
