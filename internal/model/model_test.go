package model

import (
	"encoding/json"
	"testing"

	"freecode-proxy/internal/config"
)

func TestIsKnownModel(t *testing.T) {
	r := &config.Relay{Models: []config.Model{{ID: "muse-ember"}, {ID: "freecode/custom"}}}
	cases := map[string]bool{
		"freecode/free":       true,
		"free":                true,
		"muse-ember":          true,
		"freecode/muse-ember": true,
		"freecode/custom":     true,
		"custom":              false,
		"unknown-model":       false,
		"":                    false,
	}
	for name, want := range cases {
		if got := IsKnown(name, r); got != want {
			t.Errorf("IsKnown(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestNormalizeModel(t *testing.T) {
	r := &config.Relay{DefaultModel: "freecode/free", Models: []config.Model{{ID: "muse-ember"}}}

	t.Run("missing model falls back to default and adds max_tokens", func(t *testing.T) {
		body := map[string]any{}
		Normalize(body, r, "")
		if body["model"] != "freecode/free" {
			t.Fatalf("model = %v, want freecode/free", body["model"])
		}
		if body["max_tokens"] != json.Number("8192") {
			t.Fatalf("max_tokens = %v, want 8192", body["max_tokens"])
		}
	})
	t.Run("unknown model falls back to default", func(t *testing.T) {
		body := map[string]any{"model": "gpt-unknown"}
		Normalize(body, r, "")
		if body["model"] != "freecode/free" {
			t.Fatalf("model = %v, want freecode/free", body["model"])
		}
	})
	t.Run("known model and explicit max_tokens are kept", func(t *testing.T) {
		body := map[string]any{"model": "muse-ember", "max_tokens": json.Number("64")}
		Normalize(body, r, "")
		if body["model"] != "muse-ember" {
			t.Fatalf("model = %v, want muse-ember", body["model"])
		}
		if body["max_tokens"] != json.Number("64") {
			t.Fatalf("max_tokens = %v, want 64", body["max_tokens"])
		}
	})
	t.Run("forceModel overrides request model", func(t *testing.T) {
		body := map[string]any{"model": "freecode/free"}
		Normalize(body, r, "freecode/muse-ember")
		if body["model"] != "freecode/muse-ember" {
			t.Fatalf("model = %v, want freecode/muse-ember", body["model"])
		}
	})
}
