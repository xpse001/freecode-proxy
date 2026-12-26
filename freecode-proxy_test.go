package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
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

// resetGlobals 保存并清空包级可变状态，测试结束后恢复。
func resetGlobals(t *testing.T) {
	t.Helper()
	oldForce, oldMedia := forceModel, enableMedia
	relayMu.Lock()
	oldCache := relayCache
	relayCache.path, relayCache.mtime, relayCache.info = "", time.Time{}, nil
	relayMu.Unlock()
	t.Cleanup(func() {
		forceModel, enableMedia = oldForce, oldMedia
		relayMu.Lock()
		relayCache = oldCache
		relayMu.Unlock()
	})
}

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

func TestConfigPath(t *testing.T) {
	t.Run("explicit override wins", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", `C:\custom\cfg.json`)
		if got := configPath(); got != `C:\custom\cfg.json` {
			t.Fatalf("got %q", got)
		}
	})
	t.Run("FREECODE_HOME overrides data root", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", "")
		home := t.TempDir()
		t.Setenv("FREECODE_HOME", home)
		want := filepath.Join(home, "config", "opencode", "opencode.json")
		if got := configPath(); got != want {
			t.Fatalf("got %q, want %q", got, want)
		}
	})
	t.Run("default under user home", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", "")
		t.Setenv("FREECODE_HOME", "")
		home, _ := os.UserHomeDir()
		want := filepath.Join(home, ".freecode", "native", "desktop", "config", "opencode", "opencode.json")
		if got := configPath(); got != want {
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
		want := []modelInfo{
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

func TestIsKnownModel(t *testing.T) {
	r := &relayInfo{models: []modelInfo{{ID: "muse-ember"}, {ID: "freecode/custom"}}}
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
		if got := isKnownModel(name, r); got != want {
			t.Errorf("isKnownModel(%q) = %v, want %v", name, got, want)
		}
	}
}

func TestNormalizeModel(t *testing.T) {
	resetGlobals(t)
	r := &relayInfo{defaultModel: "freecode/free", models: []modelInfo{{ID: "muse-ember"}}}

	t.Run("missing model falls back to default and adds max_tokens", func(t *testing.T) {
		body := map[string]any{}
		normalizeModel(body, r)
		if body["model"] != "freecode/free" {
			t.Fatalf("model = %v, want freecode/free", body["model"])
		}
		if body["max_tokens"] != json.Number("8192") {
			t.Fatalf("max_tokens = %v, want 8192", body["max_tokens"])
		}
	})
	t.Run("unknown model falls back to default", func(t *testing.T) {
		body := map[string]any{"model": "gpt-unknown"}
		normalizeModel(body, r)
		if body["model"] != "freecode/free" {
			t.Fatalf("model = %v, want freecode/free", body["model"])
		}
	})
	t.Run("known model and explicit max_tokens are kept", func(t *testing.T) {
		body := map[string]any{"model": "muse-ember", "max_tokens": json.Number("64")}
		normalizeModel(body, r)
		if body["model"] != "muse-ember" {
			t.Fatalf("model = %v, want muse-ember", body["model"])
		}
		if body["max_tokens"] != json.Number("64") {
			t.Fatalf("max_tokens = %v, want 64", body["max_tokens"])
		}
	})
	t.Run("forceModel overrides request model", func(t *testing.T) {
		forceModel = "freecode/muse-ember"
		defer func() { forceModel = "" }()
		body := map[string]any{"model": "freecode/free"}
		normalizeModel(body, r)
		if body["model"] != "freecode/muse-ember" {
			t.Fatalf("model = %v, want freecode/muse-ember", body["model"])
		}
	})
}

func TestConvStore(t *testing.T) {
	c := newConvStore()
	t1 := c.createdAt("ses_a")
	if t1 <= 0 {
		t.Fatalf("createdAt = %d, want positive timestamp", t1)
	}
	if t2 := c.createdAt("ses_a"); t2 != t1 {
		t.Fatalf("createdAt changed for same id: %d -> %d", t1, t2)
	}
	if t3 := c.createdAt("ses_b"); t3 < t1 {
		t.Fatalf("createdAt for new id went backwards: %d < %d", t3, t1)
	}
}

func TestConvStoreEviction(t *testing.T) {
	c := newConvStore()
	c.createdAt("ses_0")
	for i := 1; i <= maxConvs; i++ {
		c.createdAt(fmt.Sprintf("ses_%d", i))
	}
	c.mu.Lock()
	_, stillThere := c.times["ses_0"]
	orderLen := len(c.order)
	c.mu.Unlock()
	if stillThere {
		t.Fatal("oldest conversation should have been evicted")
	}
	if orderLen != maxConvs {
		t.Fatalf("order len = %d, want %d", orderLen, maxConvs)
	}
}

func TestConversationFor(t *testing.T) {
	body := map[string]any{
		"messages": []any{
			map[string]any{"role": "assistant", "content": "hi"},
			map[string]any{"role": "user", "content": "hello"},
		},
	}

	t.Run("deterministic for same body", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		a := conversationFor(req, body)
		b := conversationFor(req, body)
		if a != b {
			t.Fatalf("not deterministic: %q != %q", a, b)
		}
		if !strings.HasPrefix(a, "ses_") || len(a) != len("ses_")+32 {
			t.Fatalf("unexpected id format: %q", a)
		}
	})
	t.Run("different content gives different id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		other := map[string]any{"messages": []any{map[string]any{"role": "user", "content": "bye"}}}
		if conversationFor(req, body) == conversationFor(req, other) {
			t.Fatal("different content produced the same conversation id")
		}
	})
	t.Run("headers win in priority order", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		req.Header.Set("X-Conversation-Id", "conv-c")
		if got := conversationFor(req, body); got != "conv-c" {
			t.Fatalf("X-Conversation-Id: got %q", got)
		}
		req.Header.Set("X-Session-Id", "sess-b")
		if got := conversationFor(req, body); got != "sess-b" {
			t.Fatalf("X-Session-Id: got %q", got)
		}
		req.Header.Set("X-Freecode-Conversation", "conv-a")
		if got := conversationFor(req, body); got != "conv-a" {
			t.Fatalf("X-Freecode-Conversation: got %q", got)
		}
	})
	t.Run("invalid header is ignored", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		req.Header.Set("X-Freecode-Conversation", "bad id with spaces")
		if got := conversationFor(req, body); !strings.HasPrefix(got, "ses_") {
			t.Fatalf("got %q, want hashed ses_ id", got)
		}
	})
	t.Run("empty body still yields id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		if got := conversationFor(req, map[string]any{}); !strings.HasPrefix(got, "ses_") {
			t.Fatalf("got %q, want hashed ses_ id", got)
		}
	})
}

func TestNormalizePath(t *testing.T) {
	cases := []struct{ in, want string }{
		{"/v1/messages", "/v1/messages"},
		{"/messages", "/v1/messages"},
		{"/v1/v1/messages", "/v1/messages"},
		{"/v1/v1/v1/messages", "/v1/messages"},
		{"/v1/messages/", "/v1/messages"},
		{"/messages/", "/v1/messages"},
		{"/messages/count_tokens", "/v1/messages/count_tokens"},
		{"/v1/messages/count_tokens", "/v1/messages/count_tokens"},
		{"/models", "/v1/models"},
		{"/v1/models", "/v1/models"},
		{"/health", "/health"},
		{"/", "/"},
		{"", "/"},
		{"/unknown", "/unknown"},
	}
	for _, tc := range cases {
		if got := normalizePath(tc.in); got != tc.want {
			t.Errorf("normalizePath(%q) = %q, want %q", tc.in, got, tc.want)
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

func TestDecodeObject(t *testing.T) {
	obj, err := decodeObject([]byte(`{"model":"free","max_tokens":64}`))
	if err != nil {
		t.Fatal(err)
	}
	if obj["model"] != "free" {
		t.Fatalf("model = %v", obj["model"])
	}
	if n, ok := obj["max_tokens"].(json.Number); !ok || n.String() != "64" {
		t.Fatalf("max_tokens = %#v, want json.Number(64)", obj["max_tokens"])
	}
	for _, raw := range []string{`[]`, `"str"`, `123`, `null`, `{bad`} {
		if _, err := decodeObject([]byte(raw)); err == nil {
			t.Errorf("decodeObject(%s) expected error", raw)
		}
	}
}

func TestSendJSON(t *testing.T) {
	rec := httptest.NewRecorder()
	sendJSON(rec, http.StatusCreated, map[string]string{"a": "b"})
	if rec.Code != http.StatusCreated {
		t.Fatalf("code = %d, want %d", rec.Code, http.StatusCreated)
	}
	if ct := rec.Header().Get("content-type"); ct != "application/json; charset=utf-8" {
		t.Fatalf("content-type = %q", ct)
	}
	if cc := rec.Header().Get("cache-control"); cc != "no-store" {
		t.Fatalf("cache-control = %q", cc)
	}
	var got map[string]string
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil || got["a"] != "b" {
		t.Fatalf("body = %s (err=%v)", rec.Body.String(), err)
	}
}

func TestSendError(t *testing.T) {
	rec := httptest.NewRecorder()
	sendError(rec, http.StatusBadRequest, "invalid_request_error", "bad")
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("code = %d, want 400", rec.Code)
	}
	var got struct {
		Type  string `json:"type"`
		Error struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Type != "error" || got.Error.Type != "invalid_request_error" || got.Error.Message != "bad" {
		t.Fatalf("body = %s", rec.Body.String())
	}
}

func TestReadBody(t *testing.T) {
	t.Run("within limit", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", strings.NewReader(`{"a":1}`))
		rec := httptest.NewRecorder()
		raw, err := readBody(rec, req)
		if err != nil || string(raw) != `{"a":1}` {
			t.Fatalf("raw = %q, err = %v", raw, err)
		}
	})
	t.Run("over limit reports MaxBytesError", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/", bytes.NewReader(make([]byte, maxBody+1)))
		rec := httptest.NewRecorder()
		_, err := readBody(rec, req)
		if err == nil || !isTooLarge(err) {
			t.Fatalf("err = %v, want MaxBytesError", err)
		}
	})
}

// imageSource 取出测试请求体里第一张图片的 source 对象。
func imageSource(t *testing.T, body map[string]any) map[string]any {
	t.Helper()
	msgs := body["messages"].([]any)
	content := msgs[0].(map[string]any)["content"].([]any)
	blk := content[1].(map[string]any)
	src, ok := blk["source"].(map[string]any)
	if !ok {
		t.Fatalf("source is not an object: %#v", blk["source"])
	}
	return src
}

func TestRewriteImages(t *testing.T) {
	img := []byte{0x89, 'P', 'N', 'G', 1, 2, 3}
	b64 := base64.StdEncoding.EncodeToString(img)

	newBody := func(mime, data string) map[string]any {
		return map[string]any{
			"messages": []any{
				map[string]any{
					"role": "user",
					"content": []any{
						map[string]any{"type": "text", "text": "look"},
						map[string]any{
							"type":   "image",
							"source": map[string]any{"type": "base64", "media_type": mime, "data": data},
						},
					},
				},
			},
		}
	}

	t.Run("uploads when missing then rewrites to url", func(t *testing.T) {
		var putCalled bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != "/model-media" {
				t.Errorf("path = %s", req.URL.Path)
				w.WriteHeader(http.StatusNotFound)
				return
			}
			if got := req.Header.Get("authorization"); got != "Bearer test-key" {
				t.Errorf("authorization = %q", got)
			}
			if got := req.Header.Get("x-freecode-conversation"); got != "ses_test" {
				t.Errorf("x-freecode-conversation = %q", got)
			}
			switch req.Method {
			case http.MethodHead:
				w.WriteHeader(http.StatusNotFound)
			case http.MethodPut:
				putCalled = true
				if ct := req.Header.Get("content-type"); ct != "image/png" {
					t.Errorf("content-type = %q", ct)
				}
				got, _ := io.ReadAll(req.Body)
				if !bytes.Equal(got, img) {
					t.Errorf("uploaded payload = %v, want %v", got, img)
				}
				w.Header().Set("content-type", "application/json")
				io.WriteString(w, `{"url":"https://cdn.example/img.png"}`)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		}))
		defer srv.Close()

		r := &relayInfo{origin: srv.URL, apiKey: "test-key"}
		body := newBody("image/png", b64)
		rewriteImages(context.Background(), r, "ses_test", body)
		if !putCalled {
			t.Fatal("expected PUT upload after HEAD 404")
		}
		src := imageSource(t, body)
		if src["type"] != "url" || src["url"] != "https://cdn.example/img.png" {
			t.Fatalf("source = %#v", src)
		}
	})

	t.Run("reuses existing media via HEAD location", func(t *testing.T) {
		var putCalled bool
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.Method == http.MethodHead {
				w.Header().Set("location", "https://cdn.example/existing.png")
				w.WriteHeader(http.StatusOK)
				return
			}
			putCalled = true
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		r := &relayInfo{origin: srv.URL, apiKey: "k"}
		body := newBody("image/jpeg", b64)
		rewriteImages(context.Background(), r, "ses_test", body)
		if putCalled {
			t.Fatal("PUT should not be called when HEAD hits")
		}
		src := imageSource(t, body)
		if src["type"] != "url" || src["url"] != "https://cdn.example/existing.png" {
			t.Fatalf("source = %#v", src)
		}
	})

	t.Run("keeps base64 on upload failure", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		r := &relayInfo{origin: srv.URL, apiKey: "k"}
		body := newBody("image/png", b64)
		rewriteImages(context.Background(), r, "ses_test", body)
		src := imageSource(t, body)
		if src["type"] != "base64" || src["data"] != b64 {
			t.Fatalf("source = %#v, want original base64", src)
		}
	})

	t.Run("skips unsupported mime and invalid base64 without contacting relay", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			t.Errorf("relay should not be contacted, got %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusInternalServerError)
		}))
		defer srv.Close()

		r := &relayInfo{origin: srv.URL, apiKey: "k"}
		for _, tc := range []struct{ mime, data string }{
			{"image/bmp", b64},
			{"image/png", "!!!not-base64!!!"},
			{"image/png", ""},
		} {
			body := newBody(tc.mime, tc.data)
			rewriteImages(context.Background(), r, "ses_test", body)
			src := imageSource(t, body)
			if src["type"] != "base64" {
				t.Errorf("mime=%s data=%q: source changed: %#v", tc.mime, tc.data, src)
			}
		}
	})
}

func TestHandleCountTokens(t *testing.T) {
	t.Run("estimates tokens", func(t *testing.T) {
		// {"a":1} 共 7 个字符：7/4 = 1 余 3，向上取整为 2。
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(`{"a":1}`))
		rec := httptest.NewRecorder()
		handleCountTokens(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
		}
		var got struct {
			InputTokens int `json:"input_tokens"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.InputTokens != 2 {
			t.Fatalf("input_tokens = %d, want 2", got.InputTokens)
		}
	})
	t.Run("minimum is one token", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		handleCountTokens(rec, req)
		var got struct {
			InputTokens int `json:"input_tokens"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.InputTokens != 1 {
			t.Fatalf("input_tokens = %d, want 1", got.InputTokens)
		}
	})
	t.Run("invalid json returns 400", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(`[1,2]`))
		rec := httptest.NewRecorder()
		handleCountTokens(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("code = %d, want 400", rec.Code)
		}
	})
	t.Run("too large returns 413", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", bytes.NewReader(make([]byte, maxBody+1)))
		rec := httptest.NewRecorder()
		handleCountTokens(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("code = %d, want 413", rec.Code)
		}
	})
}

func TestHandleModels(t *testing.T) {
	resetGlobals(t)

	t.Run("falls back to builtin models without config", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
		rec := httptest.NewRecorder()
		handleModels(rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d", rec.Code)
		}
		var got struct {
			Data    []apiModel `json:"data"`
			HasMore bool       `json:"has_more"`
			FirstID string     `json:"first_id"`
			LastID  string     `json:"last_id"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Data) != len(builtinModels) {
			t.Fatalf("got %d models, want %d", len(got.Data), len(builtinModels))
		}
		if got.Data[0].ID != builtinModels[0].ID || got.Data[0].Type != "model" {
			t.Fatalf("first model = %+v", got.Data[0])
		}
		if got.FirstID != builtinModels[0].ID || got.LastID != builtinModels[len(builtinModels)-1].ID {
			t.Fatalf("first_id = %q, last_id = %q", got.FirstID, got.LastID)
		}
		if got.HasMore {
			t.Fatal("has_more should be false")
		}
	})

	t.Run("uses relay config models with freecode/ prefix", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:50650/v1","apiKey":"k"},"models":{"muse-ember":{"name":"Muse Ember 1.1"},"free":{"name":"DeepSeek"}}}}}`)
		rec := httptest.NewRecorder()
		handleModels(rec)
		var got struct {
			Data []apiModel `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Data) != 2 {
			t.Fatalf("got %d models, want 2: %+v", len(got.Data), got.Data)
		}
		if got.Data[0].ID != "freecode/muse-ember" || got.Data[0].DisplayName != "Muse Ember 1.1" {
			t.Fatalf("model[0] = %+v", got.Data[0])
		}
		if got.Data[1].ID != "freecode/free" || got.Data[1].DisplayName != "DeepSeek" {
			t.Fatalf("model[1] = %+v", got.Data[1])
		}
	})
}

func TestLoadRelay(t *testing.T) {
	resetGlobals(t)

	t.Run("missing config", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "nope.json"))
		if _, err := loadRelay(); err == nil || !strings.Contains(err.Error(), "找不到 freecode 配置") {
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
		r, err := loadRelay()
		if err != nil {
			t.Fatal(err)
		}
		if r.baseURL != "http://127.0.0.1:50650/v1" {
			t.Errorf("baseURL = %q, want trailing slash trimmed", r.baseURL)
		}
		if r.origin != "http://127.0.0.1:50650" {
			t.Errorf("origin = %q", r.origin)
		}
		if r.apiKey != "secret" {
			t.Errorf("apiKey = %q", r.apiKey)
		}
		if r.defaultModel != "freecode/muse-ember" {
			t.Errorf("defaultModel = %q", r.defaultModel)
		}
		if len(r.models) != 2 || r.models[0].ID != "muse-ember" || r.models[0].Label != "Muse Ember 1.1" {
			t.Errorf("models = %+v", r.models)
		}
	})

	t.Run("defaults when model omitted and accepts localhost", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://localhost:1234/v1","apiKey":"k"}}}}`)
		r, err := loadRelay()
		if err != nil {
			t.Fatal(err)
		}
		if r.defaultModel != "freecode/free" {
			t.Errorf("defaultModel = %q, want freecode/free", r.defaultModel)
		}
		if r.origin != "http://localhost:1234" {
			t.Errorf("origin = %q", r.origin)
		}
		if len(r.models) != 0 {
			t.Errorf("models = %+v, want empty", r.models)
		}
	})

	t.Run("rejects non-local relay", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"https://api.example.com/v1","apiKey":"k"}}}}`)
		if _, err := loadRelay(); err == nil || !strings.Contains(err.Error(), "不是本机中继") {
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
			if _, err := loadRelay(); err == nil {
				t.Errorf("config %s: expected error", cfg)
			}
		}
	})

	t.Run("rejects malformed json", func(t *testing.T) {
		writeTempConfig(t, `{not json`)
		if _, err := loadRelay(); err == nil {
			t.Fatal("expected error")
		}
	})

	t.Run("reloads when file changes", func(t *testing.T) {
		p := writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:1111/v1","apiKey":"k1"}}}}`)
		r1, err := loadRelay()
		if err != nil {
			t.Fatal(err)
		}
		if r1.apiKey != "k1" {
			t.Fatalf("apiKey = %q, want k1", r1.apiKey)
		}
		// 模拟 freecode 重启后换了端口：改写配置并推进 mtime。
		if err := os.WriteFile(p, []byte(`{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:2222/v1","apiKey":"k2"}}}}`), 0o600); err != nil {
			t.Fatal(err)
		}
		future := time.Now().Add(2 * time.Second)
		if err := os.Chtimes(p, future, future); err != nil {
			t.Fatal(err)
		}
		r2, err := loadRelay()
		if err != nil {
			t.Fatal(err)
		}
		if r2.apiKey != "k2" || r2.origin != "http://127.0.0.1:2222" {
			t.Fatalf("after change: apiKey=%q origin=%q", r2.apiKey, r2.origin)
		}
	})
}

func TestHandleHealth(t *testing.T) {
	resetGlobals(t)

	t.Run("config missing returns 503", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
		rec := httptest.NewRecorder()
		handleHealth(rec)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("code = %d, want 503", rec.Code)
		}
		var got healthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got.OK || got.Error == nil || got.Relay != nil {
			t.Fatalf("response = %+v", got)
		}
	})

	t.Run("relay reachable", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != "/model-fallback" {
				t.Errorf("path = %s, want /model-fallback", req.URL.Path)
			}
			if got := req.Header.Get("authorization"); got != "Bearer k" {
				t.Errorf("authorization = %q", got)
			}
			w.WriteHeader(http.StatusOK)
		}))
		defer srv.Close()
		writeTempConfig(t, fmt.Sprintf(`{"providers":{"freecode":{"settings":{"baseURL":"%s/v1","apiKey":"k"},"models":{"free":{"name":"DeepSeek"}}}}}`, srv.URL))

		rec := httptest.NewRecorder()
		handleHealth(rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, want 200", rec.Code)
		}
		var got healthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !got.OK || !got.RelayReachable || got.Error != nil {
			t.Fatalf("response = %+v", got)
		}
		if got.Relay == nil || got.Relay.Origin != srv.URL || got.Relay.DefaultModel != "freecode/free" {
			t.Fatalf("relay = %+v", got.Relay)
		}
		if len(got.Relay.Models) != 1 || got.Relay.Models[0] != "freecode/free" {
			t.Fatalf("models = %v", got.Relay.Models)
		}
	})

	t.Run("relay unreachable reports error", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {}))
		deadURL := srv.URL
		srv.Close()
		writeTempConfig(t, fmt.Sprintf(`{"providers":{"freecode":{"settings":{"baseURL":"%s/v1","apiKey":"k"}}}}`, deadURL))

		rec := httptest.NewRecorder()
		handleHealth(rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, want 200", rec.Code)
		}
		var got healthResponse
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if !got.OK || got.RelayReachable || got.Error == nil {
			t.Fatalf("response = %+v", got)
		}
	})
}

func TestHandleMessages(t *testing.T) {
	resetGlobals(t)

	t.Run("forwards normalized request and streams response", func(t *testing.T) {
		var gotBody map[string]any
		var gotHeaders http.Header
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if req.URL.Path != "/v1/messages" {
				t.Errorf("path = %s, want /v1/messages", req.URL.Path)
			}
			gotHeaders = req.Header.Clone()
			raw, _ := io.ReadAll(req.Body)
			gotBody, _ = decodeObject(raw)
			w.Header().Set("content-type", "text/event-stream")
			w.Header().Set("X-Freecode-Request-Id", "req-123")
			w.Header().Set("X-Should-Retry", "false")
			w.WriteHeader(http.StatusOK)
			io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		}))
		defer srv.Close()
		writeTempConfig(t, fmt.Sprintf(`{"providers":{"freecode":{"settings":{"baseURL":"%s/v1","apiKey":"relay-key"},"models":{"muse-ember":{"name":"Muse Ember 1.1"}}}}}`, srv.URL))

		enableMedia = false
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"unknown-model","messages":[{"role":"user","content":"hi"}]}`))
		rec := httptest.NewRecorder()
		handleMessages(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("content-type"); ct != "text/event-stream" {
			t.Errorf("content-type = %q", ct)
		}
		if rec.Header().Get("X-Freecode-Request-Id") != "req-123" {
			t.Errorf("X-Freecode-Request-Id = %q", rec.Header().Get("X-Freecode-Request-Id"))
		}
		if rec.Header().Get("X-Should-Retry") != "false" {
			t.Errorf("X-Should-Retry = %q", rec.Header().Get("X-Should-Retry"))
		}
		if !strings.Contains(rec.Body.String(), "message_stop") {
			t.Errorf("body = %q", rec.Body.String())
		}

		if got := gotHeaders.Get("authorization"); got != "Bearer relay-key" {
			t.Errorf("upstream authorization = %q", got)
		}
		if gotHeaders.Get("x-freecode-conversation") == "" {
			t.Error("upstream x-freecode-conversation is empty")
		}
		if gotHeaders.Get("x-freecode-conversation-created-at") == "" {
			t.Error("upstream x-freecode-conversation-created-at is empty")
		}
		if gotBody["model"] != "freecode/free" {
			t.Errorf("upstream model = %v, want default freecode/free", gotBody["model"])
		}
		if gotBody["max_tokens"] != json.Number("8192") {
			t.Errorf("upstream max_tokens = %v, want 8192", gotBody["max_tokens"])
		}
	})

	t.Run("invalid json returns 400", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:1/v1","apiKey":"k"}}}}`)
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`not-json`))
		rec := httptest.NewRecorder()
		handleMessages(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("code = %d, want 400", rec.Code)
		}
	})

	t.Run("missing config returns 503", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		handleMessages(rec, req)
		if rec.Code != http.StatusServiceUnavailable {
			t.Fatalf("code = %d, want 503", rec.Code)
		}
	})

	t.Run("upstream unreachable returns 502", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {}))
		deadURL := srv.URL
		srv.Close()
		writeTempConfig(t, fmt.Sprintf(`{"providers":{"freecode":{"settings":{"baseURL":"%s/v1","apiKey":"k"}}}}`, deadURL))
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"messages":[]}`))
		rec := httptest.NewRecorder()
		handleMessages(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("code = %d, want 502", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "无法连接 freecode 本机中继") {
			t.Fatalf("body = %s", rec.Body.String())
		}
	})
}
