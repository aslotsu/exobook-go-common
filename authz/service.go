package authz

import (
	"crypto/subtle"
	"net/http"
	"os"
	"strings"

	"github.com/gin-gonic/gin"
)

// ServiceTokenHeader carries the shared secret Linkio services present to each
// other on internal calls.
const ServiceTokenHeader = "X-Linkio-Service-Token"

// ServiceToken returns the configured SERVICE_AUTH_TOKEN for outgoing internal
// calls, or "" when unset.
func ServiceToken() string {
	return strings.TrimSpace(os.Getenv("SERVICE_AUTH_TOKEN"))
}

// IsServiceRequest reports whether the request carries the configured service
// token. It fails closed: when SERVICE_AUTH_TOKEN is unset, nothing matches.
func IsServiceRequest(c *gin.Context) bool {
	want := ServiceToken()
	got := strings.TrimSpace(c.GetHeader(ServiceTokenHeader))
	if want == "" || got == "" {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(want), []byte(got)) == 1
}

// RequireService authorizes internal calls between Linkio services and aborts
// with 401 otherwise. Fails closed: if SERVICE_AUTH_TOKEN is unset, every call
// is rejected.
func RequireService(c *gin.Context) bool {
	if !IsServiceRequest(c) {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{"error": "service credentials required"})
		return false
	}
	return true
}
