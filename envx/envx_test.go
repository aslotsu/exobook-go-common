package envx

import "testing"

func TestGet(t *testing.T) {
	t.Setenv("ENVX_GET_VALUE", "abc")
	if got := Get("ENVX_GET_VALUE", "fallback"); got != "abc" {
		t.Fatalf("expected abc, got %q", got)
	}

	t.Setenv("ENVX_GET_EMPTY", "")
	if got := Get("ENVX_GET_EMPTY", "fallback"); got != "fallback" {
		t.Fatalf("expected fallback, got %q", got)
	}
}

func TestGetBool(t *testing.T) {
	t.Setenv("ENVX_BOOL_TRUE", "yes")
	if !GetBool("ENVX_BOOL_TRUE", false) {
		t.Fatalf("expected true")
	}

	t.Setenv("ENVX_BOOL_FALSE", "off")
	if GetBool("ENVX_BOOL_FALSE", true) {
		t.Fatalf("expected false")
	}

	t.Setenv("ENVX_BOOL_BAD", "not-bool")
	if !GetBool("ENVX_BOOL_BAD", true) {
		t.Fatalf("expected fallback true")
	}
}

func TestGetInt(t *testing.T) {
	t.Setenv("ENVX_INT_VALUE", "42")
	if got := GetInt("ENVX_INT_VALUE", 7); got != 42 {
		t.Fatalf("expected 42, got %d", got)
	}

	t.Setenv("ENVX_INT_BAD", "x")
	if got := GetInt("ENVX_INT_BAD", 7); got != 7 {
		t.Fatalf("expected fallback 7, got %d", got)
	}
}
