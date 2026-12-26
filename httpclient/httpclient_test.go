package httpclient

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestNewTransportConfig(t *testing.T) {
	c := New()
	tr, ok := c.http.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", c.http.Transport)
	}
	if tr.Proxy != nil {
		t.Error("Proxy should be nil (never use system proxy)")
	}
	if !tr.DisableCompression {
		t.Error("DisableCompression should be true")
	}
	if tr.DialContext == nil {
		t.Error("DialContext should be set")
	}
}

func TestNewRequestHeaders(t *testing.T) {
	c := New()
	req, err := c.NewRequest(context.Background(), http.MethodPost, "http://127.0.0.1:1/v1/messages", "secret", "ses_abc", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := req.Header.Get("authorization"); got != "Bearer secret" {
		t.Errorf("authorization = %q", got)
	}
	if got := req.Header.Get("x-freecode-conversation"); got != "ses_abc" {
		t.Errorf("x-freecode-conversation = %q", got)
	}

	req2, err := c.NewRequest(context.Background(), http.MethodGet, "http://127.0.0.1:1/model-fallback", "secret", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := req2.Header.Get("x-freecode-conversation"); got != "" {
		t.Errorf("x-freecode-conversation should be omitted when conversation is empty, got %q", got)
	}
}

func TestDo(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if got := req.Header.Get("authorization"); got != "Bearer k" {
			t.Errorf("authorization = %q", got)
		}
		io.WriteString(w, "ok")
	}))
	defer srv.Close()

	c := New()
	req, err := c.NewRequest(context.Background(), http.MethodGet, srv.URL, "k", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := c.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "ok" {
		t.Fatalf("body = %q", body)
	}
}
