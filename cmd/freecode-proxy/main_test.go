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
