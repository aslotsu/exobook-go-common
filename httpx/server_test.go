package httpx

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func init() { gin.SetMode(gin.TestMode) }

func TestMaxBodyBytesRejectsDeclaredOversizeBody(t *testing.T) {
	r := gin.New()
	r.Use(MaxBodyBytes(10))
	r.POST("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader(strings.Repeat("x", 11))))
	if w.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("status = %d, want 413", w.Code)
	}
}

func TestMaxBodyBytesFailsReadsOfUndeclaredOversizeBody(t *testing.T) {
	r := gin.New()
	r.Use(MaxBodyBytes(10))
	var readErr error
	r.POST("/", func(c *gin.Context) {
		_, readErr = io.ReadAll(c.Request.Body)
		c.Status(http.StatusOK)
	})

	req := httptest.NewRequest(http.MethodPost, "/", io.NopCloser(strings.NewReader(strings.Repeat("x", 11))))
	req.ContentLength = -1 // chunked: size unknown up front
	r.ServeHTTP(httptest.NewRecorder(), req)
	if readErr == nil {
		t.Fatal("expected reading past the cap to fail")
	}
}

func TestMaxBodyBytesAllowsSmallBody(t *testing.T) {
	r := gin.New()
	r.Use(MaxBodyBytes(10))
	r.POST("/", func(c *gin.Context) {
		b, err := io.ReadAll(c.Request.Body)
		if err != nil || string(b) != "hello" {
			c.Status(http.StatusInternalServerError)
			return
		}
		c.Status(http.StatusOK)
	})

	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodPost, "/", strings.NewReader("hello")))
	if w.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200", w.Code)
	}
}

func TestRateLimitRejectsRequestOverBurst(t *testing.T) {
	r := gin.New()
	r.Use(RateLimit("test", 1, 3))
	r.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	for i := 0; i < 3; i++ {
		w := httptest.NewRecorder()
		r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
		if w.Code != http.StatusOK {
			t.Fatalf("request %d: status = %d, want 200", i+1, w.Code)
		}
	}
	w := httptest.NewRecorder()
	r.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusTooManyRequests {
		t.Fatalf("request 4: status = %d, want 429", w.Code)
	}
	if w.Header().Get("Retry-After") == "" {
		t.Fatal("expected a Retry-After header")
	}
}

func TestRateLimitKeysCallersSeparately(t *testing.T) {
	r := gin.New()
	r.Use(RateLimit("test", 1, 1))
	r.GET("/", func(c *gin.Context) { c.Status(http.StatusOK) })

	for _, ip := range []string{"10.0.0.1:1", "10.0.0.2:1"} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		req.RemoteAddr = ip
		w := httptest.NewRecorder()
		r.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("%s: status = %d, want 200 (separate bucket)", ip, w.Code)
		}
	}
}

func TestCORSOriginsAddsLocalhostOnlyOutsideProduction(t *testing.T) {
	t.Setenv("AUTH_REQUIRED", "false")
	t.Setenv("CORS_EXTRA_ORIGINS", " https://extra.test ,https://app.linkio.ca")
	got := CORSOrigins([]string{"https://app.linkio.ca"})
	want := []string{"https://app.linkio.ca", "http://localhost:5173", "http://localhost:5174", "https://extra.test"}
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("dev origins = %v, want %v", got, want)
	}

	t.Setenv("AUTH_REQUIRED", "true")
	t.Setenv("CORS_EXTRA_ORIGINS", "")
	got = CORSOrigins([]string{"https://app.linkio.ca"})
	if strings.Join(got, ",") != "https://app.linkio.ca" {
		t.Fatalf("prod origins = %v", got)
	}
}

func TestConfigureTrustedProxiesIgnoresForwardedForByDefault(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("TRUSTED_PLATFORM", "")
	r := gin.New()
	if err := ConfigureTrustedProxies(r); err != nil {
		t.Fatal(err)
	}
	var ip string
	r.GET("/", func(c *gin.Context) { ip = c.ClientIP() })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Forwarded-For", "6.6.6.6")
	r.ServeHTTP(httptest.NewRecorder(), req)
	if ip != "192.0.2.10" {
		t.Fatalf("ClientIP = %q, want the socket address", ip)
	}
}

func TestConfigureTrustedProxiesHonoursPlatformHeader(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "")
	t.Setenv("TRUSTED_PLATFORM", "X-Real-IP")
	r := gin.New()
	if err := ConfigureTrustedProxies(r); err != nil {
		t.Fatal(err)
	}
	var ip string
	r.GET("/", func(c *gin.Context) { ip = c.ClientIP() })
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.RemoteAddr = "192.0.2.10:1234"
	req.Header.Set("X-Real-IP", "198.51.100.7")
	r.ServeHTTP(httptest.NewRecorder(), req)
	if ip != "198.51.100.7" {
		t.Fatalf("ClientIP = %q, want the platform header value", ip)
	}
}

func TestConfigureTrustedProxiesRejectsBadCIDR(t *testing.T) {
	t.Setenv("TRUSTED_PROXIES", "not-a-cidr")
	if err := ConfigureTrustedProxies(gin.New()); err == nil {
		t.Fatal("expected an error for an invalid TRUSTED_PROXIES entry")
	}
}

func TestNewServerTimeouts(t *testing.T) {
	t.Setenv("HTTP_WRITE_TIMEOUT_SECONDS", "90")
	srv := NewServer(":0", http.NewServeMux())
	if srv.ReadHeaderTimeout.Seconds() != 5 || srv.WriteTimeout.Seconds() != 90 || srv.MaxHeaderBytes != 1<<20 {
		t.Fatalf("unexpected server config: header=%v write=%v maxHeader=%d", srv.ReadHeaderTimeout, srv.WriteTimeout, srv.MaxHeaderBytes)
	}
}
