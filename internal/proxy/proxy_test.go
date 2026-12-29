package proxy

import (
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"freecode-proxy/httpclient"
	"freecode-proxy/internal/config"
	"freecode-proxy/internal/conversation"
	"freecode-proxy/internal/direct"
	"freecode-proxy/internal/model"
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

// newServer 构造一个使用独立依赖的 Server，避免测试之间互相影响。
func newServer() *Server {
	return &Server{
		Loader: &config.Loader{},
		Client: httpclient.New(),
		Convs:  conversation.NewStore(),
	}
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

func TestHandleCountTokens(t *testing.T) {
	s := newServer()
	t.Run("estimates tokens", func(t *testing.T) {
		// {"a":1} 共 7 个字符：7/4 = 1 余 3，向上取整为 2。
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", strings.NewReader(`{"a":1}`))
		rec := httptest.NewRecorder()
		s.handleCountTokens(rec, req)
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
		s.handleCountTokens(rec, req)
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
		s.handleCountTokens(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("code = %d, want 400", rec.Code)
		}
	})
	t.Run("too large returns 413", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages/count_tokens", bytes.NewReader(make([]byte, maxBody+1)))
		rec := httptest.NewRecorder()
		s.handleCountTokens(rec, req)
		if rec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf("code = %d, want 413", rec.Code)
		}
	})
}

func TestHandleModels(t *testing.T) {
	t.Run("falls back to builtin models without config", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
		rec := httptest.NewRecorder()
		newServer().handleModels(rec)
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
		if len(got.Data) != len(model.Builtin) {
			t.Fatalf("got %d models, want %d", len(got.Data), len(model.Builtin))
		}
		if got.Data[0].ID != model.Builtin[0].ID || got.Data[0].Type != "model" {
			t.Fatalf("first model = %+v", got.Data[0])
		}
		if got.FirstID != model.Builtin[0].ID || got.LastID != model.Builtin[len(model.Builtin)-1].ID {
			t.Fatalf("first_id = %q, last_id = %q", got.FirstID, got.LastID)
		}
		if got.HasMore {
			t.Fatal("has_more should be false")
		}
	})

	t.Run("uses relay config models with freecode/ prefix", func(t *testing.T) {
		writeTempConfig(t, `{"providers":{"freecode":{"settings":{"baseURL":"http://127.0.0.1:50650/v1","apiKey":"k"},"models":{"muse-ember":{"name":"Muse Ember 1.1"},"free":{"name":"DeepSeek"}}}}}`)
		rec := httptest.NewRecorder()
		newServer().handleModels(rec)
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

func TestHandleHealth(t *testing.T) {
	t.Run("config missing returns 503", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
		rec := httptest.NewRecorder()
		newServer().handleHealth(rec)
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
		newServer().handleHealth(rec)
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
		newServer().handleHealth(rec)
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

		s := newServer()
		s.EnableMedia = false
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"unknown-model","messages":[{"role":"user","content":"hi"}]}`))
		rec := httptest.NewRecorder()
		s.handleMessages(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("content-type"); !strings.HasPrefix(ct, "text/event-stream") {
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
		newServer().handleMessages(rec, req)
		if rec.Code != http.StatusBadRequest {
			t.Fatalf("code = %d, want 400", rec.Code)
		}
	})

	t.Run("missing config returns 503", func(t *testing.T) {
		t.Setenv("FREECODE_PROXY_CONFIG", filepath.Join(t.TempDir(), "missing.json"))
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{}`))
		rec := httptest.NewRecorder()
		newServer().handleMessages(rec, req)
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
		newServer().handleMessages(rec, req)
		if rec.Code != http.StatusBadGateway {
			t.Fatalf("code = %d, want 502", rec.Code)
		}
		if !strings.Contains(rec.Body.String(), "无法连接 freecode 本机中继") {
			t.Fatalf("body = %s", rec.Body.String())
		}
	})

	t.Run("non-2xx upstream body is logged and passed through", func(t *testing.T) {
		const errBody = `{"type":"error","error":{"type":"overloaded_error","message":"Free Code couldn't complete this request right now. Try again in 5 seconds."}}`
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			w.Header().Set("content-type", "application/json")
			w.Header().Set("X-Freecode-Request-Id", "req-529")
			w.WriteHeader(529)
			io.WriteString(w, errBody)
		}))
		defer srv.Close()
		writeTempConfig(t, fmt.Sprintf(`{"providers":{"freecode":{"settings":{"baseURL":"%s/v1","apiKey":"k"}}}}`, srv.URL))

		var logBuf bytes.Buffer
		old := log.Writer()
		log.SetOutput(&logBuf)
		defer log.SetOutput(old)

		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"messages":[{"role":"user","content":"hi"}]}`))
		rec := httptest.NewRecorder()
		newServer().handleMessages(rec, req)

		if rec.Code != 529 {
			t.Fatalf("code = %d, want 529", rec.Code)
		}
		if rec.Body.String() != errBody {
			t.Fatalf("body = %q, want upstream error body passed through unchanged", rec.Body.String())
		}
		logged := logBuf.String()
		if !strings.Contains(logged, "上游错误 529") || !strings.Contains(logged, "request-id=req-529") || !strings.Contains(logged, "overloaded_error") {
			t.Fatalf("log = %q, want upstream error body logged", logged)
		}
	})
}

// writeOwnCredential 在临时 HOME 下写入独立凭据文件，供直连模式测试使用。
func writeOwnCredential(t *testing.T) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	x := make([]byte, size)
	key.X.FillBytes(x)
	y := make([]byte, size)
	key.Y.FillBytes(y)
	d := make([]byte, size)
	key.D.FillBytes(d)
	enc := base64.RawURLEncoding.EncodeToString
	cred := fmt.Sprintf(`{"refreshToken":"rt_test","dpopPrivateJwk":{"kty":"EC","crv":"P-256","x":"%s","y":"%s","d":"%s"}}`,
		enc(x), enc(y), enc(d))
	dir := filepath.Join(home, ".freecode-direct")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "credentials.json"), []byte(cred), 0o600); err != nil {
		t.Fatal(err)
	}
}

func TestDirectMode(t *testing.T) {
	writeOwnCredential(t)

	var gotBody map[string]any
	var gotHeaders http.Header
	apiSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/api/auth/freecode/time":
			w.Header().Set("x-freecode-server-time", strconv.FormatInt(time.Now().UnixMilli(), 10))
			w.WriteHeader(http.StatusOK)
		case "/api/auth/oauth2/token":
			w.Header().Set("content-type", "application/json")
			io.WriteString(w, `{"access_token":"at_test","expires_in":3600}`)
		case "/api/workspace/funded-models":
			w.Header().Set("content-type", "application/json")
			io.WriteString(w, `{"defaultModel":"free","models":[{"id":"free","label":"DeepSeek 4.1 Flash 12-14"}]}`)
		case "/api/workspace/inference/v1/messages":
			gotHeaders = req.Header.Clone()
			raw, _ := io.ReadAll(req.Body)
			plain := raw
			if req.Header.Get("content-encoding") == "gzip" {
				if zr, err := gzip.NewReader(bytes.NewReader(raw)); err == nil {
					plain, _ = io.ReadAll(zr)
					zr.Close()
				}
			}
			gotBody, _ = decodeObject(plain)
			// 与真实上游一致：外层是 NDJSON 进度包络，最终 SSE 响应出现在终态记录之后。
			w.Header().Set("content-type", "application/vnd.freecode.inference-progress")
			w.Header().Set("X-Freecode-Request-Id", "mdl_outer")
			io.WriteString(w, "{\"queued\":false}\n")
			io.WriteString(w, `{"status":200,"headers":[["cache-control","no-store"],["content-type","text/event-stream; charset=utf-8"],["x-freecode-request-id","req-direct"],["x-freecode-trace-id","trc-direct"]]}`+"\n")
			io.WriteString(w, "data: {\"type\":\"message_stop\"}\n\n")
		default:
			t.Errorf("unexpected request: %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	s := newServer()
	s.EnableMedia = false
	s.Direct = direct.New(direct.Options{OwnLogin: true, AuthOrigin: apiSrv.URL, APIOrigin: apiSrv.URL})

	t.Run("messages forwards to direct api", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", strings.NewReader(`{"model":"unknown-model","messages":[{"role":"user","content":"hi"}]}`))
		rec := httptest.NewRecorder()
		s.handleMessages(rec, req)

		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
		}
		if ct := rec.Header().Get("content-type"); !strings.HasPrefix(ct, "text/event-stream") {
			t.Errorf("content-type = %q", ct)
		}
		if rec.Header().Get("X-Freecode-Request-Id") != "req-direct" {
			t.Errorf("X-Freecode-Request-Id = %q", rec.Header().Get("X-Freecode-Request-Id"))
		}
		if !strings.Contains(rec.Body.String(), "message_stop") {
			t.Errorf("body = %q", rec.Body.String())
		}
		if got := gotHeaders.Get("authorization"); got != "DPoP at_test" {
			t.Errorf("upstream authorization = %q", got)
		}
		if gotHeaders.Get("dpop") == "" {
			t.Error("upstream dpop header is empty")
		}
		if got := gotHeaders.Get("user-agent"); got != "opencode/latest/2.5.1/cli" {
			t.Errorf("upstream user-agent = %q", got)
		}
		if gotHeaders.Get("x-freecode-resumable") != "1" || gotHeaders.Get("x-freecode-inference-progress") != "1" ||
			gotHeaders.Get("x-freecode-resume-protocol") != "2" || gotHeaders.Get("x-freecode-resume-id") == "" || gotHeaders.Get("content-encoding") != "gzip" {
			t.Errorf("upstream engine headers missing: %v", gotHeaders)
		}
		if rec.Header().Get("X-Freecode-Trace-Id") != "trc-direct" {
			t.Errorf("X-Freecode-Trace-Id = %q", rec.Header().Get("X-Freecode-Trace-Id"))
		}
		if got := gotHeaders.Get("x-freecode-surface"); got != "desktop" {
			t.Errorf("x-freecode-surface = %q", got)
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

	t.Run("models come from funded-models", func(t *testing.T) {
		rec := httptest.NewRecorder()
		s.handleModels(rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d", rec.Code)
		}
		var got struct {
			Data []apiModel `json:"data"`
		}
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if len(got.Data) != 1 || got.Data[0].ID != "freecode/free" || got.Data[0].DisplayName != "DeepSeek 4.1 Flash 12-14" {
			t.Fatalf("models = %+v", got.Data)
		}
	})

	t.Run("health reports direct mode", func(t *testing.T) {
		rec := httptest.NewRecorder()
		s.handleHealth(rec)
		if rec.Code != http.StatusOK {
			t.Fatalf("code = %d, body = %s", rec.Code, rec.Body.String())
		}
		var got map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
			t.Fatal(err)
		}
		if got["ok"] != true || got["mode"] != "direct" {
			t.Fatalf("health = %v", got)
		}
		if got["defaultModel"] != "freecode/free" {
			t.Fatalf("defaultModel = %v", got["defaultModel"])
		}
	})
}
