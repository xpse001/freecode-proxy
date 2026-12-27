package main

import "testing"

func TestEnvOr(t *testing.T) {
	t.Setenv("FREECODE_TEST_ENVOR", "")
	if got := envOr("FREECODE_TEST_ENVOR", "def"); got != "def" {
		t.Fatalf("empty env: got %q, want %q", got, "def")
	}
	t.Setenv("FREECODE_TEST_ENVOR", "val")
	if got := envOr("FREECODE_TEST_ENVOR", "def"); got != "val" {
		t.Fatalf("set env: got %q, want %q", got, "val")
	}
}

func TestDirectDefault(t *testing.T) {
	t.Setenv("FREECODE_PROXY_DIRECT", "")
	if !directDefault() {
		t.Fatal("direct mode should be enabled by default")
	}
	t.Setenv("FREECODE_PROXY_DIRECT", "1")
	if !directDefault() {
		t.Fatal("FREECODE_PROXY_DIRECT=1 should enable direct mode")
	}
	t.Setenv("FREECODE_PROXY_DIRECT", "0")
	if directDefault() {
		t.Fatal("FREECODE_PROXY_DIRECT=0 should disable direct mode")
	}
}

func TestResolveDirectMode(t *testing.T) {
	cases := []struct {
		direct, relay, want bool
	}{
		{true, false, true},
		{false, false, false},
		{true, true, false},
		{false, true, false},
	}
	for _, tc := range cases {
		if got := resolveDirectMode(tc.direct, tc.relay); got != tc.want {
			t.Errorf("resolveDirectMode(%v, %v) = %v, want %v", tc.direct, tc.relay, got, tc.want)
		}
	}
}

func TestAtoiOr(t *testing.T) {
	cases := []struct {
		in   string
		def  int
		want int
	}{
		{"9000", 8787, 9000},
		{"", 8787, 8787},
		{"abc", 8787, 8787},
		{"-1", 8787, -1},
	}
	for _, tc := range cases {
		if got := atoiOr(tc.in, tc.def); got != tc.want {
			t.Errorf("atoiOr(%q, %d) = %d, want %d", tc.in, tc.def, got, tc.want)
		}
	}
}
