package httpx

import (
	"fmt"
	"log"
	"math"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/aslotsu/exobook-go-common/authz"
	"github.com/aslotsu/exobook-go-common/envx"
	"github.com/gin-gonic/gin"
	"golang.org/x/time/rate"
)

// NewServer returns an http.Server with timeouts that stop slow-client and
// header-flood exhaustion. Each value can be overridden in seconds via
// HTTP_READ_HEADER_TIMEOUT_SECONDS, HTTP_READ_TIMEOUT_SECONDS,
// HTTP_WRITE_TIMEOUT_SECONDS and HTTP_IDLE_TIMEOUT_SECONDS.
func NewServer(addr string, h http.Handler) *http.Server {
	seconds := func(key string, fallback int) time.Duration {
		return time.Duration(envx.GetInt(key, fallback)) * time.Second
	}
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: seconds("HTTP_READ_HEADER_TIMEOUT_SECONDS", 5),
		ReadTimeout:       seconds("HTTP_READ_TIMEOUT_SECONDS", 30),
		WriteTimeout:      seconds("HTTP_WRITE_TIMEOUT_SECONDS", 60),
		IdleTimeout:       seconds("HTTP_IDLE_TIMEOUT_SECONDS", 120),
		MaxHeaderBytes:    1 << 20,
	}
}

// MaxBodyBytes caps the request body at n bytes. A declared Content-Length over
// the cap is rejected with 413 up front; otherwise reads past the cap fail.
func MaxBodyBytes(n int64) gin.HandlerFunc {
	return func(c *gin.Context) {
		if c.Request.ContentLength > n {
			c.AbortWithStatusJSON(http.StatusRequestEntityTooLarge, gin.H{"error": "request body too large"})
			return
		}
		if c.Request.Body != nil {
			c.Request.Body = http.MaxBytesReader(c.Writer, c.Request.Body, n)
		}
		c.Next()
	}
}

type limiterEntry struct {
	limiter  *rate.Limiter
	lastSeen time.Time
}

type limiterStore struct {
	mu      sync.Mutex
	entries map[string]*limiterEntry
	limit   rate.Limit
	burst   int
	idleTTL time.Duration
	now     func() time.Time
}

func (s *limiterStore) get(key string) *rate.Limiter {
	s.mu.Lock()
	defer s.mu.Unlock()
	entry, ok := s.entries[key]
	if !ok {
		entry = &limiterEntry{limiter: rate.NewLimiter(s.limit, s.burst)}
		s.entries[key] = entry
	}
	entry.lastSeen = s.now()
	return entry.limiter
}

func (s *limiterStore) evictIdle() {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := s.now().Add(-s.idleTTL)
	for key, entry := range s.entries {
		if entry.lastSeen.Before(cutoff) {
			delete(s.entries, key)
		}
	}
}

// RateLimit allows perMinute requests per caller with the given burst. Callers
// are keyed by authenticated user ID, falling back to the client IP. Over the
// limit it responds 429 with Retry-After.
//
// The state is in memory and per instance: with N replicas a caller gets up to
// N times the limit. A Redis-backed limiter is the follow-up if a service runs
// more than one replica.
func RateLimit(name string, perMinute int, burst int) gin.HandlerFunc {
	if perMinute <= 0 {
		perMinute = 1
	}
	if burst <= 0 {
		burst = 1
	}
	store := &limiterStore{
		entries: map[string]*limiterEntry{},
		limit:   rate.Limit(float64(perMinute) / 60.0),
		burst:   burst,
		idleTTL: 10 * time.Minute,
		now:     time.Now,
	}
	go func() {
		ticker := time.NewTicker(time.Minute)
		defer ticker.Stop()
		for range ticker.C {
			store.evictIdle()
		}
	}()

	return func(c *gin.Context) {
		key := authz.AuthenticatedUserID(c)
		if key == "" {
			key = "ip:" + c.ClientIP()
		} else {
			key = "user:" + key
		}
		reservation := store.get(key).Reserve()
		if !reservation.OK() {
			c.Header("Retry-After", "60")
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded"})
			return
		}
		if delay := reservation.Delay(); delay > 0 {
			reservation.Cancel()
			c.Header("Retry-After", strconv.Itoa(int(math.Ceil(delay.Seconds()))))
			c.AbortWithStatusJSON(http.StatusTooManyRequests, gin.H{"error": "rate limit exceeded", "limit": name})
			return
		}
		c.Next()
	}
}

// CORSOrigins returns the production origins, plus the local dev servers only
// when auth is not required, plus any CORS_EXTRA_ORIGINS (comma-separated).
func CORSOrigins(prod []string) []string {
	origins := append([]string{}, prod...)
	if !authz.AuthRequired() {
		origins = append(origins, "http://localhost:5173", "http://localhost:5174")
	}
	for _, origin := range strings.Split(os.Getenv("CORS_EXTRA_ORIGINS"), ",") {
		if origin = strings.TrimSpace(origin); origin != "" {
			origins = append(origins, origin)
		}
	}
	seen := map[string]struct{}{}
	result := make([]string, 0, len(origins))
	for _, origin := range origins {
		if _, ok := seen[origin]; ok {
			continue
		}
		seen[origin] = struct{}{}
		result = append(result, origin)
	}
	return result
}

// ConfigureTrustedProxies decides which forwarding headers ClientIP believes.
//
//   - TRUSTED_PROXIES: comma-separated CIDRs/IPs of the proxies in front of the
//     service. When empty, no proxy is trusted and ClientIP is the socket
//     address (X-Forwarded-For is ignored, so it can't be spoofed).
//   - TRUSTED_PLATFORM: "cloudflare" (CF-Connecting-IP), "google-app-engine",
//     or a header name the platform's edge always overwrites (e.g. X-Real-IP).
//     When set, ClientIP reads that header first.
func ConfigureTrustedProxies(r *gin.Engine) error {
	var proxies []string
	for _, proxy := range strings.Split(os.Getenv("TRUSTED_PROXIES"), ",") {
		if proxy = strings.TrimSpace(proxy); proxy != "" {
			proxies = append(proxies, proxy)
		}
	}
	if err := r.SetTrustedProxies(proxies); err != nil {
		return fmt.Errorf("httpx: invalid TRUSTED_PROXIES: %w", err)
	}

	switch platform := strings.TrimSpace(os.Getenv("TRUSTED_PLATFORM")); strings.ToLower(platform) {
	case "":
	case "cloudflare":
		r.TrustedPlatform = gin.PlatformCloudflare
	case "google-app-engine", "appengine":
		r.TrustedPlatform = gin.PlatformGoogleAppEngine
	default:
		r.TrustedPlatform = platform
	}
	log.Printf("httpx: trusted_proxies=%d trusted_platform=%q", len(proxies), r.TrustedPlatform)
	return nil
}
