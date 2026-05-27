package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/gin-gonic/gin"
)

var errInvalidBearerToken = errors.New("invalid bearer token")

type jwtHeader struct {
	Alg string `json:"alg"`
}

type jwtClaims struct {
	Subject   string      `json:"sub"`
	ExpiresAt json.Number `json:"exp,omitempty"`
	NotBefore json.Number `json:"nbf,omitempty"`
}

// AuthRequired reports whether authenticated identity must be supplied.
// Production-like environments require auth by default, while local development
// can still run without a gateway unless AUTH_REQUIRED is explicitly enabled.
func AuthRequired() bool {
	if raw, ok := os.LookupEnv("AUTH_REQUIRED"); ok {
		switch strings.ToLower(strings.TrimSpace(raw)) {
		case "1", "true", "yes", "on":
			return true
		case "0", "false", "no", "off":
			return false
		}
	}

	if strings.EqualFold(os.Getenv("GIN_MODE"), gin.ReleaseMode) {
		return true
	}

	return strings.EqualFold(os.Getenv("APP_ENV"), "production") || strings.EqualFold(os.Getenv("ENV"), "production")
}

func configuredHeaders() []string {
	headers := []string{}
	if header := strings.TrimSpace(os.Getenv("AUTH_USER_HEADER")); header != "" {
		headers = append(headers, header)
	}

	headers = append(headers, "X-Authenticated-User-ID", "X-User-ID")

	seen := make(map[string]struct{}, len(headers))
	result := make([]string, 0, len(headers))
	for _, header := range headers {
		if header == "" {
			continue
		}

		key := strings.ToLower(header)
		if _, exists := seen[key]; exists {
			continue
		}

		seen[key] = struct{}{}
		result = append(result, header)
	}

	return result
}

func configuredJWTSecret() string {
	for _, key := range []string{"AUTH_JWT_HMAC_SECRET", "SUPABASE_JWT_SECRET", "JWT_SECRET"} {
		if value := strings.TrimSpace(os.Getenv(key)); value != "" {
			return value
		}
	}

	return ""
}

func BearerTokenValidationEnabled() bool {
	return configuredJWTSecret() != ""
}

func trustForwardedIdentityHeader() bool {
	for _, key := range []string{"AUTH_TRUST_USER_HEADER", "AUTH_TRUST_IDENTITY_HEADER"} {
		if raw, ok := os.LookupEnv(key); ok {
			switch strings.ToLower(strings.TrimSpace(raw)) {
			case "1", "true", "yes", "on":
				return true
			case "0", "false", "no", "off":
				return false
			}
		}
	}

	return configuredJWTSecret() == ""
}

func TrustForwardedIdentityHeader() bool {
	return trustForwardedIdentityHeader()
}

func bearerToken(c *gin.Context) string {
	authHeader := strings.TrimSpace(c.GetHeader("Authorization"))
	if authHeader == "" {
		return ""
	}

	parts := strings.Fields(authHeader)
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") {
		return ""
	}

	return strings.TrimSpace(parts[1])
}

func parseUnixTimestamp(value json.Number) (int64, bool, error) {
	if value == "" {
		return 0, false, nil
	}

	if intValue, err := value.Int64(); err == nil {
		return intValue, true, nil
	}

	floatValue, err := strconv.ParseFloat(value.String(), 64)
	if err != nil {
		return 0, false, errInvalidBearerToken
	}

	return int64(floatValue), true, nil
}

func validateBearerToken(token, secret string) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return "", errInvalidBearerToken
	}

	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", errInvalidBearerToken
	}

	var header jwtHeader
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return "", errInvalidBearerToken
	}

	if !strings.EqualFold(strings.TrimSpace(header.Alg), "HS256") {
		return "", errInvalidBearerToken
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errInvalidBearerToken
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errInvalidBearerToken
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(signature, mac.Sum(nil)) {
		return "", errInvalidBearerToken
	}

	var claims jwtClaims
	decoder := json.NewDecoder(strings.NewReader(string(payloadBytes)))
	decoder.UseNumber()
	if err := decoder.Decode(&claims); err != nil {
		return "", errInvalidBearerToken
	}

	subject := strings.TrimSpace(claims.Subject)
	if subject == "" {
		return "", errInvalidBearerToken
	}

	now := time.Now().Unix()

	if expiresAt, ok, err := parseUnixTimestamp(claims.ExpiresAt); err != nil {
		return "", errInvalidBearerToken
	} else if ok && now >= expiresAt {
		return "", errInvalidBearerToken
	}

	if notBefore, ok, err := parseUnixTimestamp(claims.NotBefore); err != nil {
		return "", errInvalidBearerToken
	} else if ok && now < notBefore {
		return "", errInvalidBearerToken
	}

	return subject, nil
}

func authenticatedUserID(c *gin.Context) (string, error) {
	if secret := configuredJWTSecret(); secret != "" {
		if token := bearerToken(c); token != "" {
			return validateBearerToken(token, secret)
		}
	}

	if !trustForwardedIdentityHeader() {
		return "", nil
	}

	for _, header := range configuredHeaders() {
		if value := strings.TrimSpace(c.GetHeader(header)); value != "" {
			return value, nil
		}
	}

	return "", nil
}

// AuthenticatedUserID extracts the authenticated user ID from a verified bearer
// token when configured, or from trusted forwarded headers when allowed.
func AuthenticatedUserID(c *gin.Context) string {
	userID, _ := authenticatedUserID(c)
	return userID
}

// RequireAuthenticatedUser returns the authenticated user ID when present.
// Requests without an authenticated identity are rejected.
func RequireAuthenticatedUser(c *gin.Context) (string, bool) {
	currentUserID, err := authenticatedUserID(c)
	if err != nil {
		c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
			"error": "invalid auth token",
		})
		return "", false
	}

	if currentUserID != "" {
		return currentUserID, true
	}

	c.AbortWithStatusJSON(http.StatusUnauthorized, gin.H{
		"error": "authenticated user identity is required",
	})
	return "", false
}

// RequireCurrentUserMatch ensures the authenticated user is one of the allowed IDs.
func RequireCurrentUserMatch(c *gin.Context, allowedIDs ...string) bool {
	currentUserID, ok := RequireAuthenticatedUser(c)
	if !ok {
		return false
	}

	for _, allowedID := range allowedIDs {
		if strings.TrimSpace(allowedID) == currentUserID {
			return true
		}
	}

	c.AbortWithStatusJSON(http.StatusForbidden, gin.H{
		"error": "authenticated user does not match request",
	})
	return false
}

// RequirePathUser ensures the authenticated user matches a given path parameter.
func RequirePathUser(c *gin.Context, param string) (string, bool) {
	userID := strings.TrimSpace(c.Param(param))
	if userID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": param + " is required"})
		return "", false
	}

	if !RequireCurrentUserMatch(c, userID) {
		return "", false
	}

	return userID, true
}

// RequireQueryUser ensures the authenticated user matches a given query parameter.
func RequireQueryUser(c *gin.Context, param string) (string, bool) {
	userID := strings.TrimSpace(c.Query(param))
	if userID == "" {
		c.JSON(http.StatusBadRequest, gin.H{"error": param + " is required"})
		return "", false
	}

	if !RequireCurrentUserMatch(c, userID) {
		return "", false
	}

	return userID, true
}
