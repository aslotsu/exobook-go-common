package authz

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gin-gonic/gin"
)

func serviceContext(token string) (*gin.Context, *httptest.ResponseRecorder) {
	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodPost, "/internal", nil)
	if token != "" {
		c.Request.Header.Set(ServiceTokenHeader, token)
	}
	return c, w
}

func TestRequireServiceRejectsWhenUnconfigured(t *testing.T) {
	t.Setenv("SERVICE_AUTH_TOKEN", "")
	c, w := serviceContext("anything")
	if RequireService(c) {
		t.Fatal("expected rejection when SERVICE_AUTH_TOKEN is unset")
	}
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", w.Code)
	}
}

func TestRequireServiceRejectsMissingOrWrongToken(t *testing.T) {
	t.Setenv("SERVICE_AUTH_TOKEN", "the-real-token")
	for _, presented := range []string{"", "wrong-token", "the-real-token-x"} {
		c, w := serviceContext(presented)
		if RequireService(c) {
			t.Fatalf("token %q should be rejected", presented)
		}
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("token %q: status = %d, want 401", presented, w.Code)
		}
	}
}

func TestRequireServiceAcceptsCorrectToken(t *testing.T) {
	t.Setenv("SERVICE_AUTH_TOKEN", "the-real-token")
	c, w := serviceContext("the-real-token")
	if !RequireService(c) {
		t.Fatalf("expected the correct token to pass, status %d", w.Code)
	}
	if c.IsAborted() {
		t.Fatal("request should not be aborted")
	}
}
