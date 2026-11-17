package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

// TestMain clears auth env that a developer's shell might export, so the
// tests below see only what they set themselves.
func TestMain(m *testing.M) {
	for _, key := range []string{
		"AUTH_REQUIRED", "GIN_MODE", "APP_ENV", "ENV",
		"AUTH_JWT_HMAC_SECRET", "SUPABASE_JWT_SECRET", "JWT_SECRET",
		"AUTH_JWKS_URL", "SUPABASE_URL", "AUTH_JWT_AUDIENCE", "AUTH_JWT_ISSUER",
		"AUTH_TRUST_USER_HEADER", "AUTH_TRUST_IDENTITY_HEADER", "AUTH_USER_HEADER",
	} {
		os.Unsetenv(key)
	}
	os.Exit(m.Run())
}

func TestValidateConfigFailsInReleaseWithoutVerifier(t *testing.T) {
	t.Setenv("GIN_MODE", "release")

	if err := ValidateConfig(); err == nil {
		t.Fatal("expected an error when auth is required and nothing can verify a token")
	}
}

func TestValidateConfigFailsInReleaseWithHeaderTrust(t *testing.T) {
	t.Setenv("GIN_MODE", "release")
	t.Setenv("AUTH_JWKS_URL", "https://example.test/jwks")
	t.Setenv("AUTH_TRUST_USER_HEADER", "true")

	if err := ValidateConfig(); err == nil {
		t.Fatal("expected an error when header trust is enabled while auth is required")
	}
}

func TestValidateConfigPassesInReleaseWithJWKS(t *testing.T) {
	t.Setenv("GIN_MODE", "release")
	t.Setenv("SUPABASE_URL", "https://proj.supabase.co")

	if err := ValidateConfig(); err != nil {
		t.Fatalf("expected a JWKS-backed release config to pass, got %v", err)
	}
}

func TestValidateConfigPassesInDevelopment(t *testing.T) {
	if err := ValidateConfig(); err != nil {
		t.Fatalf("development config should never fail, got %v", err)
	}
}

func TestHeaderNeverTrustedWhenAuthRequired(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("AUTH_TRUST_USER_HEADER", "true")

	if TrustForwardedIdentityHeader() {
		t.Fatal("the forwarded header must never be trusted when auth is required")
	}

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-Authenticated-User-ID", "user-1")

	if RequireCurrentUserMatch(c, "user-1") {
		t.Fatal("expected header-only identity to be rejected when auth is required")
	}
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want %d", w.Code, http.StatusUnauthorized)
	}
}

func TestConfigSummaryHasNoSecretValues(t *testing.T) {
	t.Setenv("AUTH_JWT_HMAC_SECRET", "super-secret-value")
	t.Setenv("SUPABASE_URL", "https://proj.supabase.co")

	summary := ConfigSummary()
	if strings.Contains(summary, "super-secret-value") || strings.Contains(summary, "proj.supabase.co") {
		t.Fatalf("summary leaks config values: %q", summary)
	}
	if !strings.Contains(summary, "hs256=true") || !strings.Contains(summary, "jwks=true") {
		t.Fatalf("summary missing expected flags: %q", summary)
	}
}

// hsToken signs an HS256 token with arbitrary claims.
func hsToken(t *testing.T, secret string, claims map[string]any) string {
	t.Helper()
	enc := func(v any) string {
		b, err := json.Marshal(v)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		return base64.RawURLEncoding.EncodeToString(b)
	}
	unsigned := enc(map[string]string{"alg": "HS256", "typ": "JWT"}) + "." + enc(claims)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unsigned))
	return unsigned + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestClaimChecks(t *testing.T) {
	const secret = "claims-secret"
	exp := time.Now().Add(time.Hour).Unix()

	cases := []struct {
		name        string
		supabaseURL string
		claims      map[string]any
		wantOK      bool
	}{
		{"valid", "", map[string]any{"sub": "u", "exp": exp, "aud": "authenticated"}, true},
		{"missing exp", "", map[string]any{"sub": "u", "aud": "authenticated"}, false},
		{"missing aud", "", map[string]any{"sub": "u", "exp": exp}, false},
		{"wrong aud", "", map[string]any{"sub": "u", "exp": exp, "aud": "anon"}, false},
		{"aud array containing authenticated", "", map[string]any{"sub": "u", "exp": exp, "aud": []string{"other", "authenticated"}}, true},
		{"aud array without authenticated", "", map[string]any{"sub": "u", "exp": exp, "aud": []string{"other"}}, false},
		{"right iss", "https://proj.supabase.co/", map[string]any{"sub": "u", "exp": exp, "aud": "authenticated", "iss": "https://proj.supabase.co/auth/v1"}, true},
		{"wrong iss", "https://proj.supabase.co", map[string]any{"sub": "u", "exp": exp, "aud": "authenticated", "iss": "https://evil.supabase.co/auth/v1"}, false},
		{"missing iss when checked", "https://proj.supabase.co", map[string]any{"sub": "u", "exp": exp, "aud": "authenticated"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if tc.supabaseURL != "" {
				t.Setenv("SUPABASE_URL", tc.supabaseURL)
				// Keep JWKS fetching out of an HS256 test.
				t.Setenv("AUTH_JWKS_URL", "http://127.0.0.1:0/unused")
			}
			_, err := validateBearerToken(hsToken(t, secret, tc.claims), secret)
			if tc.wantOK && err != nil {
				t.Fatalf("expected the token to be accepted, got %v", err)
			}
			if !tc.wantOK && err == nil {
				t.Fatal("expected the token to be rejected")
			}
		})
	}
}

func TestAudienceOverride(t *testing.T) {
	const secret = "claims-secret"
	t.Setenv("AUTH_JWT_AUDIENCE", "linkio")
	token := hsToken(t, secret, map[string]any{"sub": "u", "exp": time.Now().Add(time.Hour).Unix(), "aud": "linkio"})
	if _, err := validateBearerToken(token, secret); err != nil {
		t.Fatalf("expected AUTH_JWT_AUDIENCE to be honoured, got %v", err)
	}
}

func TestIssuerOverride(t *testing.T) {
	const secret = "claims-secret"
	t.Setenv("AUTH_JWT_ISSUER", "https://auth.example.test")
	token := hsToken(t, secret, map[string]any{"sub": "u", "exp": time.Now().Add(time.Hour).Unix(), "aud": "authenticated", "iss": "https://auth.example.test"})
	if _, err := validateBearerToken(token, secret); err != nil {
		t.Fatalf("expected AUTH_JWT_ISSUER to be honoured, got %v", err)
	}
}

func TestAuthRequiredWhenGinSwitchedToReleaseInCode(t *testing.T) {
	previous := gin.Mode()
	gin.SetMode(gin.ReleaseMode)
	t.Cleanup(func() { gin.SetMode(previous) })

	if !AuthRequired() {
		t.Fatal("gin release mode set in code should require auth")
	}
	if err := ValidateConfig(); err == nil {
		t.Fatal("release mode without a verifier should fail validation")
	}
}
