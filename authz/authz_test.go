package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
	"time"

	"github.com/gin-gonic/gin"
)

func TestRequireCurrentUserMatchUsesValidBearerToken(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("AUTH_JWT_HMAC_SECRET", "test-secret")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("Authorization", "Bearer "+signedToken("test-secret", "user-1", time.Now().Add(time.Hour).Unix()))
	c.Request.Header.Set("X-Authenticated-User-ID", "spoofed-user")

	if !RequireCurrentUserMatch(c, "user-1") {
		t.Fatalf("expected auth check to accept a valid bearer token")
	}
}

func TestRequireCurrentUserMatchRejectsInvalidBearerToken(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("AUTH_JWT_HMAC_SECRET", "test-secret")
	t.Setenv("AUTH_TRUST_USER_HEADER", "true")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("Authorization", "Bearer bad.token.value")
	c.Request.Header.Set("X-Authenticated-User-ID", "user-1")

	if RequireCurrentUserMatch(c, "user-1") {
		t.Fatalf("expected auth check to reject an invalid bearer token")
	}

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
	}
}

// Local development (auth not required, no verifier) still trusts the header so
// services can run without a gateway.
func TestRequireCurrentUserMatchAllowsForwardedHeaderInDevelopment(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "false")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-Authenticated-User-ID", "user-1")

	if !RequireCurrentUserMatch(c, "user-1") {
		t.Fatalf("expected auth check to allow the forwarded header in development")
	}
}

func TestRequireCurrentUserMatchDoesNotTrustHeaderByDefaultWhenJWTSecretConfigured(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("AUTH_JWT_HMAC_SECRET", "test-secret")

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/", nil)
	c.Request.Header.Set("X-Authenticated-User-ID", "user-1")

	if RequireCurrentUserMatch(c, "user-1") {
		t.Fatalf("expected auth check to reject header-only identity when JWT validation is configured")
	}

	if w.Code != http.StatusUnauthorized {
		t.Fatalf("expected status %d, got %d", http.StatusUnauthorized, w.Code)
	}
}

func TestAuthRequiredDefaultsToFalseOutsideProduction(t *testing.T) {
	unsetIfSet(t, "AUTH_REQUIRED")
	unsetIfSet(t, "GIN_MODE")
	unsetIfSet(t, "APP_ENV")
	unsetIfSet(t, "ENV")

	if AuthRequired() {
		t.Fatalf("expected auth to be optional outside production")
	}
}

func TestAuthRequiredDefaultsToTrueInProduction(t *testing.T) {
	unsetIfSet(t, "AUTH_REQUIRED")
	t.Setenv("APP_ENV", "production")

	if !AuthRequired() {
		t.Fatalf("expected auth to be required in production")
	}
}

func signedToken(secret, subject string, expiresAt int64) string {
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	payload := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"sub":%q,"exp":%d,"aud":"authenticated"}`, subject, expiresAt)))
	unsigned := header + "." + payload

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(unsigned))
	signature := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return unsigned + "." + signature
}

func unsetIfSet(t *testing.T, key string) {
	t.Helper()
	if _, ok := os.LookupEnv(key); ok {
		t.Setenv(key, "")
	}
}
