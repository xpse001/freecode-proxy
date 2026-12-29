package conversation

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestStore(t *testing.T) {
	s := NewStore()
	t1 := s.CreatedAt("ses_a")
	if t1 <= 0 {
		t.Fatalf("CreatedAt = %d, want positive timestamp", t1)
	}
	if t2 := s.CreatedAt("ses_a"); t2 != t1 {
		t.Fatalf("CreatedAt changed for same id: %d -> %d", t1, t2)
	}
	if t3 := s.CreatedAt("ses_b"); t3 < t1 {
		t.Fatalf("CreatedAt for new id went backwards: %d < %d", t3, t1)
	}
}

func TestStoreEviction(t *testing.T) {
	s := NewStore()
	s.CreatedAt("ses_0")
	for i := 1; i <= maxConvs; i++ {
		s.CreatedAt(fmt.Sprintf("ses_%d", i))
	}
	s.mu.Lock()
	_, stillThere := s.times["ses_0"]
	orderLen := len(s.order)
	s.mu.Unlock()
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
		a := For(req, body)
		b := For(req, body)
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
		if For(req, body) == For(req, other) {
			t.Fatal("different content produced the same conversation id")
		}
	})
	t.Run("headers win in priority order", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		req.Header.Set("X-Conversation-Id", "conv-c")
		if got := For(req, body); got != "conv-c" {
			t.Fatalf("X-Conversation-Id: got %q", got)
		}
		req.Header.Set("X-Session-Id", "sess-b")
		if got := For(req, body); got != "sess-b" {
			t.Fatalf("X-Session-Id: got %q", got)
		}
		req.Header.Set("X-Freecode-Conversation", "conv-a")
		if got := For(req, body); got != "conv-a" {
			t.Fatalf("X-Freecode-Conversation: got %q", got)
		}
	})
	t.Run("invalid header is ignored", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		req.Header.Set("X-Freecode-Conversation", "bad id with spaces")
		if got := For(req, body); !strings.HasPrefix(got, "ses_") {
			t.Fatalf("got %q, want hashed ses_ id", got)
		}
	})
	t.Run("empty body still yields id", func(t *testing.T) {
		req := httptest.NewRequest(http.MethodPost, "/v1/messages", nil)
		if got := For(req, map[string]any{}); !strings.HasPrefix(got, "ses_") {
			t.Fatalf("got %q, want hashed ses_ id", got)
		}
	})
}
