package ids

import (
	"strings"
	"testing"
)

func TestNewPostIDFormat(t *testing.T) {
	id := NewPostID()

	if !strings.HasPrefix(id, PrefixPost+"_") {
		t.Fatalf("expected post prefix, got %q", id)
	}

	body := strings.TrimPrefix(id, PrefixPost+"_")
	if len(body) != BodyLength {
		t.Fatalf("expected body length %d, got %d", BodyLength, len(body))
	}

	for _, r := range body {
		if !strings.ContainsRune(alphabet, r) {
			t.Fatalf("expected base62 body, got invalid rune %q in %q", r, id)
		}
	}
}

func TestNewRejectsInvalidPrefix(t *testing.T) {
	tests := []string{"", "   ", "post_internal"}

	for _, input := range tests {
		t.Run(input, func(t *testing.T) {
			if _, err := New(input); err == nil {
				t.Fatalf("expected error for prefix %q", input)
			}
		})
	}
}
