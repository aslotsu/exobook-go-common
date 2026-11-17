package authz

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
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
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Subject   string          `json:"sub"`
	ExpiresAt json.Number     `json:"exp,omitempty"`
	NotBefore json.Number     `json:"nbf,omitempty"`
	Audience  json.RawMessage `json:"aud,omitempty"` // a string or an array of strings
	Issuer    string          `json:"iss,omitempty"`
	Role      string          `json:"role,omitempty"`
}

// expectedAudience is the audience a user access token must carry. Supabase
// mints user tokens with aud "authenticated".
func expectedAudience() string {
	if value := strings.TrimSpace(os.Getenv("AUTH_JWT_AUDIENCE")); value != "" {
		return value
	}
	return "authenticated"
}

// expectedIssuer is the issuer a token must carry, or "" when the issuer is not
// checked. AUTH_JWT_ISSUER wins; otherwise it is derived from SUPABASE_URL.
func expectedIssuer() string {
	if value := strings.TrimSpace(os.Getenv("AUTH_JWT_ISSUER")); value != "" {
		return value
	}
	if base := strings.TrimRight(strings.TrimSpace(os.Getenv("SUPABASE_URL")), "/"); base != "" {
		return base + "/auth/v1"
	}
	return ""
}

// audienceMatches accepts aud as either a single string or an array of strings.
func audienceMatches(raw json.RawMessage, want string) bool {
	if len(raw) == 0 {
		return false
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return single == want
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		for _, aud := range many {
			if aud == want {
				return true
			}
		}
	}
	return false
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

	// Services switch gin to release mode in code (gin.SetMode) from their own
	// flags, which never sets GIN_MODE. Treat that as production too.
	if gin.Mode() == gin.ReleaseMode {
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

// bearerValidationConfigured reports whether this process can verify a bearer
// token at all — by shared secret (HS256), by published keys (ES256), or both.
//
// It gates two things that must move together: whether tokens are verified, and
// whether the forwarded identity header is trusted. Keeping them on one
// predicate is what stops a deployment that verifies nothing *and* trusts
// nothing (locking everyone out) or verifies nothing *and* trusts everything
// (the header spoof).
func bearerValidationConfigured() bool {
	return configuredJWTSecret() != "" || jwksEndpoint() != ""
}

func BearerTokenValidationEnabled() bool {
	return bearerValidationConfigured()
}

func trustForwardedIdentityHeader() bool {
	// When auth is required (production-like environments) a forwarded header is
	// never a credential, whatever the env says. ValidateConfig refuses to start
	// such a process at all; this is the defence in depth behind it.
	if AuthRequired() {
		return false
	}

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

	// Default: trust the header only while nothing can verify a token. Once
	// verification is configured the header is no longer a credential.
	return !bearerValidationConfigured()
}

// explicitHeaderTrustRequested reports whether the env asks to trust the
// forwarded identity header, independent of AuthRequired.
func explicitHeaderTrustRequested() bool {
	for _, key := range []string{"AUTH_TRUST_USER_HEADER", "AUTH_TRUST_IDENTITY_HEADER"} {
		switch strings.ToLower(strings.TrimSpace(os.Getenv(key))) {
		case "1", "true", "yes", "on":
			return true
		}
	}
	return false
}

// ValidateConfig returns an error when the process would accept spoofable
// identity in an environment that requires auth. Call it from main() and exit
// on error.
func ValidateConfig() error {
	if !AuthRequired() {
		return nil
	}
	if !bearerValidationConfigured() {
		return errors.New("authz: auth is required but no token verifier is configured; set SUPABASE_URL (ES256/JWKS) or AUTH_JWKS_URL, and/or SUPABASE_JWT_SECRET (HS256)")
	}
	if explicitHeaderTrustRequested() {
		return errors.New("authz: AUTH_TRUST_USER_HEADER/AUTH_TRUST_IDENTITY_HEADER must not be true when auth is required")
	}
	return nil
}

// ConfigSummary describes the auth mode for a startup log line. It contains
// booleans only, never secret values.
func ConfigSummary() string {
	return fmt.Sprintf(
		"auth_required=%t bearer_tokens=%t jwks=%t hs256=%t issuer_check=%t trust_forwarded_headers=%t",
		AuthRequired(),
		bearerValidationConfigured(),
		jwksEndpoint() != "",
		configuredJWTSecret() != "",
		expectedIssuer() != "",
		trustForwardedIdentityHeader(),
	)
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

// validateBearerToken verifies a token's signature and claims and returns its
// subject.
//
// Two algorithms are accepted, and which one applies is decided by the token
// header, never by the caller: HS256 against the configured shared secret, and
// ES256 against the project's published JWKS. Supabase signs user access tokens
// with ES256 and only its legacy API keys with HS256, so HS256-only
// verification rejects every real user token.
//
// `alg: none` and every other value are rejected by falling through to the
// default branch — the classic JWT forgery is a token that names an algorithm
// the verifier treats as "skip the signature".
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

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errInvalidBearerToken
	}

	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return "", errInvalidBearerToken
	}

	signingInput := []byte(parts[0] + "." + parts[1])

	switch strings.ToUpper(strings.TrimSpace(header.Alg)) {
	case "HS256":
		if secret == "" {
			return "", errInvalidBearerToken
		}
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(signingInput)
		if !hmac.Equal(signature, mac.Sum(nil)) {
			return "", errInvalidBearerToken
		}
	case "ES256":
		if !verifyES256(signingInput, signature, strings.TrimSpace(header.Kid)) {
			return "", errInvalidBearerToken
		}
	default:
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

	// exp is mandatory: a token without one would be valid forever.
	if expiresAt, ok, err := parseUnixTimestamp(claims.ExpiresAt); err != nil || !ok {
		return "", errInvalidBearerToken
	} else if now >= expiresAt {
		return "", errInvalidBearerToken
	}

	if notBefore, ok, err := parseUnixTimestamp(claims.NotBefore); err != nil {
		return "", errInvalidBearerToken
	} else if ok && now < notBefore {
		return "", errInvalidBearerToken
	}

	if !audienceMatches(claims.Audience, expectedAudience()) {
		return "", errInvalidBearerToken
	}

	if issuer := expectedIssuer(); issuer != "" && strings.TrimRight(claims.Issuer, "/") != strings.TrimRight(issuer, "/") {
		return "", errInvalidBearerToken
	}

	return subject, nil
}

func authenticatedUserID(c *gin.Context) (string, error) {
	// A presented token is always the identity when verification is configured:
	// no silent fallback to the header if it fails to verify, or an attacker
	// could downgrade by sending a deliberately bad token alongside a spoofed
	// header.
	if bearerValidationConfigured() {
		if token := bearerToken(c); token != "" {
			return validateBearerToken(token, configuredJWTSecret())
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
