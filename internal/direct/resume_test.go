package direct

import (
	"bytes"
	"compress/gzip"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestEncodeAttemptBody(t *testing.T) {
	orig := map[string]any{
		"model":      "freecode/free",
		"max_tokens": 16,
		"messages":   []any{map[string]any{"role": "user", "content": "hi"}},
		"stream":     true,
	}
	payload, err := encodeAttemptBody(orig, "attempt-1", 1700000000123)
	if err != nil {
		t.Fatal(err)
	}
	if _, exists := orig["freecode_attempt"]; exists {
		t.Fatal("encodeAttemptBody mutated the caller's body")
	}
	zr, err := gzip.NewReader(bytes.NewReader(payload))
	if err != nil {
		t.Fatal(err)
	}
	raw, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	zr.Close()
	var got struct {
		Model   string `json:"model"`
		Stream  bool   `json:"stream"`
		Attempt struct {
			ID          string `json:"id"`
			Protocol    int    `json:"protocol"`
			CreatedAtMS int64  `json:"created_at_ms"`
		} `json:"freecode_attempt"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatal(err)
	}
	if got.Model != "freecode/free" || !got.Stream || got.Attempt.ID != "attempt-1" || got.Attempt.Protocol != 2 || got.Attempt.CreatedAtMS != 1700000000123 {
		t.Fatalf("decoded request = %+v", got)
	}
}

func progressTestResponse(body string) *http.Response {
	return &http.Response{
		StatusCode: http.StatusOK,
		Status:     "200 OK",
		Header:     http.Header{"Content-Type": []string{inferenceProgressType}},
		Body:       io.NopCloser(strings.NewReader(body)),
	}
}

func TestDecodeInferenceProgressSSE(t *testing.T) {
	sse := "event: content_block_delta\ndata: {\"delta\":{\"text\":\"OK\"}}\n\nevent: message_stop\ndata: {\"type\":\"message_stop\"}\n\n"
	envelope := "{\"queued\":false}\n{\"fallback\":\"rate_limited\"}\n" +
		`{"status":200,"headers":[["cache-control","no-store"],["content-type","text/event-stream; charset=utf-8"],["x-freecode-request-id","mdl_1"],["x-freecode-trace-id","trc_1"]]}` + "\n" + sse
	resp := progressTestResponse(envelope)
	out, err := decodeInferenceProgress(resp)
	if err != nil {
		t.Fatal(err)
	}
	if out.StatusCode != 200 || out.Header.Get("content-type") != "text/event-stream; charset=utf-8" ||
		out.Header.Get("x-freecode-request-id") != "mdl_1" || out.Header.Get("cache-control") != "no-store" {
		t.Fatalf("decoded headers/status = %d %v", out.StatusCode, out.Header)
	}
	if out.Header.Get(inferenceProgressType) != "" || len(out.Header.Values("content-type")) != 1 {
		t.Fatalf("envelope headers leaked into final response: %v", out.Header)
	}
	body, err := io.ReadAll(out.Body)
	if err != nil {
		t.Fatal(err)
	}
	out.Body.Close()
	if string(body) != sse {
		t.Fatalf("final body = %q, want %q", body, sse)
	}
}

func TestDecodeInferenceProgressError(t *testing.T) {
	errBody := `{"type":"error","error":{"type":"api_error","code":"desktop_client_required"}}`
	envelope := "{\"queued\":false}\n" + `{"status":403,"headers":[["content-type","application/json"],["x-freecode-request-id","mdl_2"]]}` + "\n" + errBody
	out, err := decodeInferenceProgress(progressTestResponse(envelope))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(out.Body)
	out.Body.Close()
	if out.StatusCode != 403 || string(body) != errBody || out.Header.Get("x-freecode-request-id") != "mdl_2" {
		t.Fatalf("decoded = %d %v %s", out.StatusCode, out.Header, body)
	}
}

func TestDecodeInferenceProgressInvalid(t *testing.T) {
	if _, err := decodeInferenceProgress(progressTestResponse("{\"queued\":false}\n")); err == nil {
		t.Fatal("expected an error when the stream ends before the final status record")
	}
	if _, err := decodeInferenceProgress(progressTestResponse("not json\n")); err == nil {
		t.Fatal("expected an error for a malformed record")
	}
	out, err := decodeInferenceProgress(progressTestResponse("{\"status\":204,\"headers\":[]}\nignored"))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(out.Body)
	if out.StatusCode != 204 || len(body) != 0 {
		t.Fatalf("204 decoded status=%d body=%q", out.StatusCode, body)
	}
}

func TestDecodeInferenceProgressPassthrough(t *testing.T) {
	plain := &http.Response{StatusCode: 200, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(`{"ok":true}`))}
	out, err := decodeInferenceProgress(plain)
	if err != nil || out != plain {
		t.Fatalf("plain response was modified: %v", err)
	}
}
