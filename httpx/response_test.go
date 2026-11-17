package httpx

import (
	"bytes"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
)

func TestRespondInternalErrorHidesMessageAndLogsIt(t *testing.T) {
	var buf bytes.Buffer
	log.SetOutput(&buf)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })

	w := httptest.NewRecorder()
	c, _ := gin.CreateTestContext(w)
	c.Request = httptest.NewRequest(http.MethodGet, "/api/thing", nil)
	c.Request.Header.Set("X-Request-ID", "req-1")

	RespondInternalError(c, "pq: relation \"users\" does not exist")

	if w.Code != http.StatusInternalServerError {
		t.Fatalf("status = %d, want 500", w.Code)
	}
	if strings.Contains(w.Body.String(), "relation") {
		t.Fatalf("response leaks the internal message: %s", w.Body.String())
	}
	if !strings.Contains(w.Body.String(), "internal server error") {
		t.Fatalf("unexpected body: %s", w.Body.String())
	}
	logged := buf.String()
	if !strings.Contains(logged, "relation") || !strings.Contains(logged, "/api/thing") || !strings.Contains(logged, "req-1") {
		t.Fatalf("log line missing details: %q", logged)
	}
}
