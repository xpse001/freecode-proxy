// Package conversation 负责为每次请求确定会话 ID，并记录会话首次出现的时间。
package conversation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"regexp"
	"sync"
	"time"
)

// maxConvs 是会话创建时间缓存的最大条数，超出按 FIFO 淘汰。
const maxConvs = 500

// Store 记录每个会话首次出现的时间（Unix 毫秒），
// 通过 x-freecode-conversation-created-at 传给中继。
// 容量上限 maxConvs，超出后按插入顺序（FIFO）淘汰最老的会话。
type Store struct {
	mu    sync.Mutex
	order []string         // 插入顺序，用于淘汰
	times map[string]int64 // 会话 ID -> 首次出现时间（Unix 毫秒）
}

// NewStore 创建一个空的会话存储。
func NewStore() *Store {
	return &Store{times: map[string]int64{}}
}

// CreatedAt 返回会话 id 的首次出现时间；首次见到时记录当前时间并返回。
// 超过 maxConvs 时淘汰最早插入的会话。
func (s *Store) CreatedAt(id string) int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	if t, ok := s.times[id]; ok {
		return t
	}
	now := time.Now().UnixMilli()
	s.times[id] = now
	s.order = append(s.order, id)
	if len(s.order) > maxConvs {
		old := s.order[0]
		s.order = s.order[1:]
		delete(s.times, old)
	}
	return now
}

// convIDRe 是合法的会话 ID 格式：字母数字开头，总长 1-128，可含 . _ : -。
var convIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// For 决定一次请求归属的会话 ID：
//  1. 优先使用请求头 X-Freecode-Conversation / X-Session-Id / X-Conversation-Id（格式合法才采用）；
//  2. 否则用「首条 user 消息的 content + system 前 2000 字节」的 SHA-256 派生稳定 ID，
//     同一段对话的后续请求会自然落到同一个会话。
func For(req *http.Request, body map[string]any) string {
	for _, h := range []string{"X-Freecode-Conversation", "X-Session-Id", "X-Conversation-Id"} {
		if v := req.Header.Get(h); convIDRe.MatchString(v) {
			return v
		}
	}
	// 取首条 user 消息的 content 作为种子。
	var seedContent []byte
	if msgs, ok := body["messages"].([]any); ok {
		for _, m := range msgs {
			mm, ok := m.(map[string]any)
			if !ok {
				continue
			}
			if role, _ := mm["role"].(string); role == "user" {
				seedContent, _ = json.Marshal(mm["content"])
				break
			}
		}
	}
	if seedContent == nil {
		seedContent = []byte(`""`)
	}
	// system 只取前 2000 字节参与哈希，避免超长提示词拖慢计算。
	var sysBytes []byte
	if sys, ok := body["system"]; ok && sys != nil {
		sysBytes, _ = json.Marshal(sys)
	} else {
		sysBytes = []byte(`""`)
	}
	if len(sysBytes) > 2000 {
		sysBytes = sysBytes[:2000]
	}
	sum := sha256.Sum256(append(append(seedContent, '|'), sysBytes...))
	// 取前 16 字节（32 位十六进制）作为会话 ID，前缀 ses_ 与 freecode 的会话命名一致。
	return "ses_" + hex.EncodeToString(sum[:16])
}
