package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// writeTempConfig 写入一份临时 freecode 配置，并把 FREECODE_PROXY_CONFIG 指向它。
func writeTempConfig(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "opencode.json")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("FREECODE_PROXY_CONFIG", p)
	return p
}

func TestPath(t *testing.T) {
	t.Run("explicit override wins", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", `C:\custom\cfg.json`)
		if got := Path(); got != `C:\custom\cfg.json` {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("FREECODE_HOME overrides data root", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", "")
		home := t.TempDir()
		t.Setenv("FREECODE_HOME", home)
		want := filepath.Join(home, "config", "opencode", "opencode.json")
		if got := Path(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("default under user home", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", "")
		t.Setenv("FREECODE_HOME", "")
		home, _ := os.UserHomeDir()
		want := filepath.Join(home, ".freecode", "native", "desktop", "config", "opencode", "opencode.json")
		if got := Path(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
}

func TestParseModels(t *testing.T) {
	t.Run("empty input", func(t *testing.T) {
		if got := parseModels(nil); got != nil {
			t.Fatalf("nil input: got %v", got)
		}
		if got := parseModels(json.RawMessage(`{}`)); len(got) != 0 {
			t.Fatalf("empty object: got %v", got)
		}
	})
	t.Run("preserves order and falls back to id as label", func(t *testing.T) {
		raw := json.RawMessage(`{"muse-ember":{"name":"Muse Ember 1.1"},"free":{},"gemini-neon":{"name":"Gemini Helium"}}`)
		got := parseModels(raw)
		want := []Model{
			{ID: "muse-ember", Label: "Muse Ember 1.1"},
			{ID: "free", Label: "free"},
			{ID: "gemini-neon", Label: "Gemini Helium"},
		}
		if len(got) != len(want) {
			t.Fatalf("got %d models, want %d: %v", len(got), len(want), got)
		}
		for i := range want {
			if got[i] != want[i] {
				t.Errorf("model[%d] = %+v, want %+v", i, got[i], want[i])
			}
		}
	})
	t.Run("invalid shapes return nil", func(t *testing.T) {
		for _, raw := range []string{`[]`, `"x"`, `null`, `{"a":`, `{"a":1}`} {
			if got := parseModels(json.RawMessage(raw)); got != nil {
				t.Errorf("raw %s: got %v, want nil", raw, got)
			}
		}
	})
}

func TestLoaderLoad(t *testing.T) {
	t.Run("missing config", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "nope.json"))
		if _, err := (&Loader{}).Load(); err == nil || !strings.Contains(err.Error(), "找不到 freecode 配置") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("valid config", func(t *testing.T) {
		writeTempConfig(t, `{
			"model": "freecode/muse-ember",
			"providers": {"freecode": {
				"settings": {"baseURL": "http://127.0.0.1:50650/v1/", "apiKey": "secret"},
				"models": {"muse-ember": {"name": "Muse Ember 1.1"}, "free": {"name": "DeepSeek"}}
			}}
		}`)
		r, err := (&Loader{}).Load()
		if err != nil {
			t.Fatal(err)
		}
		if r.BaseURL != "http://127.0.0.1:50650/v1" {
			t.Errorf("BaseURL = %q, want trailing slash trimmed", r.BaseURL)
		}
		if r.Origin != "http://127.0.0.1:50650" {
			t.Errorf("Origin = %q", r.Origin)
		}
		if r.APIKey != "secret" {
			t.Errorf("APIKey = %q", r.APIKey)
		}
		if r.DefaultModel != "freecode/muse-ember" {
			t.Errorf("DefaultModel = %q", r.DefaultModel)
		}
		if len(r.Models) != 2 || r.Models[0].ID != "muse-ember" || r.Models[0].Label != "Muse Ember 1.1" {
			t.Errorf("Models = %+v", r.Models)
		}
	})

	t.Run("defaults when model omitted and accepts localhost", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://localhost:1234/v1","apiKey":"k"}}}}`)
		r, err := (&Loader{}).Load()
		if err != nil {
			t.Fatal(err)
		}
		if r.DefaultModel != "freecode/free" {
			t.Errorf("DefaultModel = %q, want freecode/free", r.DefaultModel)
		}
		if r.Origin != "http://localhost:1234" {
			t.Errorf("Origin = %q", r.Origin)
		}
		if len(r.Models) != 0 {
			t.Errorf("Models = %+v, want empty", r.Models)
		}
	})

	t.Run("rejects non-local relay", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"https://api.example.com/v1","apiKey":"k"}}}}`)
		if _, err := (&Loader{}).Load(); err == nil || !strings.Contains(err.Error(), "不是本机中继") {
			t.Fatalf("err = %v", err)
		}
	})

	t.Run("rejects missing provider or credentials", func(t *testing.T) {
		for _, cfg := range []string{
			`{}`,
			`{"providers":{"other":{"settings":{"baseURL":"http://127.0.0.1:1/v1","apiKey":"k"}}}}`,
			`{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:1/v1"}}}}`,
			`{"providers":{"freecode":{"settings":{"apiKey":"k"}}}}`,
		} {
			writeTempConfig(t, cfg)
			if _, err := (&Loader{}).Load(); err == nil {
				t.Errorf("config %s: expected error", cfg)
			}
		}
	})

	t.Run("rejects malformed json", func(t *testing.T) {
		writeTempConfig(t, `{not json`)
		if _, err := (&Loader{}).Load(); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("reloads when file changes", func(t *testing.T) {
		p := writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:1111/v1","apiKey":"k1"}}}}`)
		l := &Loader{}
		r1, err := l.Load()
		if err != nil {
			t.Fatal(err)
		}
		if r1.APIKey != "k1" {
			t.Fatalf("APIKey = %q, want k1", r1.APIKey)
		}
		// 模拟 freecode 重启后换了端口：改写配置并推进 mtime。
		if err := os.WriteFile(p, []byte(`{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:2222/v1","apiKey":"k2"}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(2 * time.Second)
		if err := os.Chtimes(p, future, future); err != nil {
			t.Fatal(err)
		}
		r2, err := l.Load()
		if err != nil {
			t.Fatal(err)
		}
		if r2.APIKey != "k2" || r2.Origin != "http://127.0.0.1:2222" {
			t.Fatalf("after change: APIKey=%q Origin=%q", r2.APIKey, r2.Origin)
		}
	})
}
