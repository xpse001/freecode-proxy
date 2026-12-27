package media

import (
	"bytes"
	"context"
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"freecode-proxy/httpclient"
	"freecode-proxy/internal/config"
)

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

		relay := &config.Relay{Origin: srv.URL, APIKey: "test-key"}
		body := newBody("image/png", b64)
		RewriteImages(context.Background(), &RelayUploader{Client: httpclient.New(), Relay: relay}, "ses_test", body)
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

		relay := &config.Relay{Origin: srv.URL, APIKey: "k"}
		body := newBody("image/jpeg", b64)
		RewriteImages(context.Background(), &RelayUploader{Client: httpclient.New(), Relay: relay}, "ses_test", body)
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

		relay := &config.Relay{Origin: srv.URL, APIKey: "k"}
		body := newBody("image/png", b64)
		RewriteImages(context.Background(), &RelayUploader{Client: httpclient.New(), Relay: relay}, "ses_test", body)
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

		relay := &config.Relay{Origin: srv.URL, APIKey: "k"}
		for _, tc := range []struct{ mime, data string }{
			{"image/bmp", b64},
			{"image/png", "!!!not-base64!!!"},
			{"image/png", ""},
		} {
			body := newBody(tc.mime, tc.data)
			RewriteImages(context.Background(), &RelayUploader{Client: httpclient.New(), Relay: relay}, "ses_test", body)
			src := imageSource(t, body)
			if src["type"] != "base64" {
				t.Errorf("mime=%s data=%q: source changed: %#v", tc.mime, tc.data, src)
			}
		}
	})
}
