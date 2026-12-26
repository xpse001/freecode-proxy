// Package proxy 实现代理的 HTTP 层：路由、四个端点处理器，以及入站请求/响应工具。
package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"strconv"
	"time"
	"unicode/utf8"

	"freecode-proxy/httpclient"
	"freecode-proxy/internal/config"
	"freecode-proxy/internal/conversation"
	"freecode-proxy/internal/media"
	"freecode-proxy/internal/model"
)

// maxBody 是请求体上限 16MB，超出返回 413。
const maxBody = 16 << 20

// Server 持有代理处理请求所需的全部依赖，替代原来的包级全局变量。
type Server struct {
	Loader      *config.Loader      // 读取并缓存 freecode 配置
	Client      *httpclient.Client  // 访问本机中继的公共 HTTP 客户端
	Convs       *conversation.Store // 会话首次出现时间存储
	ForceModel  string              // 非空时强制覆盖所有请求的 model（--model 或 FREECODE_PROXY_MODEL）
	EnableMedia bool                // 是否把 base64 图片上传到中继并改写为 url（FREECODE_PROXY_MEDIA != "0"）
}

// Handler 返回组装好路由的 http.Handler。
// 所有路径先归一化再分发；方法不匹配或未知路径返回 404。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		path := normalizePath(req.URL.Path)
		switch {
		case req.Method == http.MethodPost && path == "/v1/messages":
			s.handleMessages(w, req)
		case req.Method == http.MethodPost && path == "/v1/messages/count_tokens":
			s.handleCountTokens(w, req)
		case req.Method == http.MethodGet && path == "/v1/models":
			s.handleModels(w)
		case req.Method == http.MethodGet && path == "/health":
			s.handleHealth(w)
		default:
			sendError(w, http.StatusNotFound, "not_found_error", fmt.Sprintf("未知路由: %s %s", req.Method, path))
		}
	})
	return mux
}

// handleMessages 处理 POST /v1/messages，是代理的核心转发流程：
//
//	读中继配置 → 读请求体 → 归一化模型 → 计算会话 ID → 改写图片 → 转发到中继 → 流式回写响应
//
// 错误映射：配置缺失 503、请求体超限 413、非法 JSON 400、中继不可达 502。
func (s *Server) handleMessages(w http.ResponseWriter, req *http.Request) {
	// 1. 读取中继配置（带 mtime 缓存，freecode 重启后自动重读）。
	r, err := s.Loader.Load()
	if err != nil {
		sendError(w, http.StatusServiceUnavailable, "api_error", err.Error())
		return
	}

	// 2. 读取并解析请求体。
	raw, err := readBody(w, req)
	if err != nil {
		if isTooLarge(err) {
			sendError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "请求体超过 16MB 限制")
			return
		}
		sendError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败")
		return
	}
	body, err := decodeObject(raw)
	if err != nil {
		sendError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON")
		return
	}

	// 3. 归一化模型名与 max_tokens。
	model.Normalize(body, r, s.ForceModel)
	// 4. 确定会话 ID 及其首次出现时间。
	conversationID := conversation.For(req, body)
	createdAt := s.Convs.CreatedAt(conversationID)
	// 5. 可选：把 base64 图片上传到中继并改写为 url。
	if s.EnableMedia {
		media.RewriteImages(req.Context(), s.Client, r, conversationID, body)
	}

	// 6. 重新序列化后转发（map 键会按字典序输出，对 JSON 语义无影响）。
	payload, err := json.Marshal(body)
	if err != nil {
		sendError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON")
		return
	}

	started := time.Now()
	// 7. 构造上游请求：注入 relayKey 与会话头。
	upReq, err := s.Client.NewRequest(req.Context(), http.MethodPost, r.BaseURL+"/messages", r.APIKey, conversationID, bytes.NewReader(payload))
	if err != nil {
		sendError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}
	upReq.Header.Set("content-type", "application/json")
	upReq.Header.Set("x-freecode-conversation-created-at", strconv.FormatInt(createdAt, 10))

	// 8. 发起转发；中继不可达时返回 502 并提示原因。
	upstream, err := s.Client.Do(upReq)
	if err != nil {
		if req.Context().Err() != nil {
			return // 客户端已断开
		}
		reason := err.Error()
		if ue, ok := err.(*url.Error); ok {
			reason = ue.Err.Error()
		}
		log.Printf("[proxy] 中继不可达 (%s): %s", r.Origin, reason)
		sendError(w, http.StatusBadGateway, "api_error",
			fmt.Sprintf("无法连接 freecode 本机中继 (%s): %s。请确认 freecode 正在运行；若刚重启过，代理会自动重读配置。", r.Origin, reason))
		return
	}
	defer upstream.Body.Close()

	// 9. 透传上游的 content-type 与关键响应头，状态码原样返回。
	ct := upstream.Header.Get("content-type")
	if ct == "" {
		ct = "application/json"
	}
	w.Header().Set("content-type", ct)
	w.Header().Set("cache-control", "no-store")
	for _, name := range []string{"X-Freecode-Request-Id", "X-Freecode-Trace-Id", "X-Should-Retry", "Retry-After"} {
		if v := upstream.Header.Get(name); v != "" {
			w.Header().Set(name, v)
		}
	}
	w.WriteHeader(upstream.StatusCode)

	// 10. 逐块回写响应体并立即 Flush，保证 SSE 流式输出不被缓冲。
	flusher, _ := w.(http.Flusher)
	writeChunk := func(p []byte) bool {
		if _, werr := w.Write(p); werr != nil {
			return false
		}
		if flusher != nil {
			flusher.Flush()
		}
		return true
	}
	// 非 2xx 响应：错误体通常是一小段 JSON（如 529 的 overloaded_error），
	// 先读最多 4KB 记一行日志，再原样回写给客户端，方便排查上游错误原因。
	clientGone := false
	if upstream.StatusCode >= 400 {
		head, _ := io.ReadAll(io.LimitReader(upstream.Body, maxErrorLogBytes))
		if len(head) > 0 {
			rid := upstream.Header.Get("X-Freecode-Request-Id")
			if rid != "" {
				log.Printf("[proxy] 上游错误 %d (request-id=%s): %s", upstream.StatusCode, rid, oneLine(head))
			} else {
				log.Printf("[proxy] 上游错误 %d: %s", upstream.StatusCode, oneLine(head))
			}
			clientGone = !writeChunk(head)
		}
	}
	buf := make([]byte, 32*1024)
	for !clientGone {
		n, rerr := upstream.Body.Read(buf)
		if n > 0 && !writeChunk(buf[:n]) {
			break
		}
		if rerr != nil {
			if rerr != io.EOF && req.Context().Err() == nil {
				log.Printf("[proxy] 流中断: %v", rerr)
			}
			break
		}
	}
	// 11. 记录一条访问日志（模型、会话、状态码、耗时）。
	log.Printf("[proxy] POST /v1/messages model=%v conv=%s -> %d (%dms)",
		body["model"], conversationID, upstream.StatusCode, time.Since(started).Milliseconds())
}

// handleCountTokens 处理 POST /v1/messages/count_tokens。
// 不调用上游，只把请求体重新序列化后按「字符数 / 4 向上取整」粗估 input_tokens，最小为 1。
func (s *Server) handleCountTokens(w http.ResponseWriter, req *http.Request) {
	raw, err := readBody(w, req)
	if err != nil {
		if isTooLarge(err) {
			sendError(w, http.StatusRequestEntityTooLarge, "invalid_request_error", "请求体超过 16MB 限制")
			return
		}
		sendError(w, http.StatusBadRequest, "invalid_request_error", "读取请求体失败")
		return
	}
	body, err := decodeObject(raw)
	if err != nil {
		sendError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON")
		return
	}
	normalized, err := json.Marshal(body)
	if err != nil {
		sendError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON")
		return
	}
	inputTokens := utf8.RuneCount(normalized) / 4
	if utf8.RuneCount(normalized)%4 != 0 {
		inputTokens++
	}
	if inputTokens < 1 {
		inputTokens = 1
	}
	sendJSON(w, http.StatusOK, map[string]int{"input_tokens": inputTokens})
}

// apiModel 是 /v1/models 返回的单条模型（Anthropic 风格字段）。
type apiModel struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	CreatedAt   string `json:"created_at"`
}

// handleModels 处理 GET /v1/models：优先返回 freecode 配置里的模型清单（补上 freecode/ 前缀），
// 读不到配置或清单为空时回退到内置列表。
func (s *Server) handleModels(w http.ResponseWriter) {
	list := model.Builtin
	if r, err := s.Loader.Load(); err == nil && len(r.Models) > 0 {
		list = make([]config.Model, 0, len(r.Models))
		for _, m := range r.Models {
			list = append(list, config.Model{ID: "freecode/" + m.ID, Label: m.Label})
		}
	}
	// createdAt 用固定占位时间，客户端只关心 id 与 display_name。
	createdAt := "1970-01-01T00:00:00.000Z"
	data := make([]apiModel, 0, len(list))
	for _, m := range list {
		data = append(data, apiModel{Type: "model", ID: m.ID, DisplayName: m.Label, CreatedAt: createdAt})
	}
	var firstID, lastID any
	if len(data) > 0 {
		firstID = data[0].ID
		lastID = data[len(data)-1].ID
	}
	sendJSON(w, http.StatusOK, map[string]any{
		"data":     data,
		"has_more": false,
		"first_id": firstID,
		"last_id":  lastID,
	})
}

// healthRelay 是 /health 响应里的中继信息。
type healthRelay struct {
	Origin       string   `json:"origin"`
	BaseURL      string   `json:"baseURL"`
	DefaultModel string   `json:"defaultModel"`
	Models       []string `json:"models"`
}

// healthResponse 是 /health 的响应体。
// OK 表示配置是否可用；RelayReachable 表示中继是否连通；Error 非空时说明原因。
type healthResponse struct {
	OK             bool         `json:"ok"`
	Config         string       `json:"config"`
	Relay          *healthRelay `json:"relay"`
	RelayReachable bool         `json:"relayReachable"`
	Error          *string      `json:"error"`
}

// handleHealth 处理 GET /health：返回配置路径与中继信息，并实时探测中继的 /model-fallback
// 判断是否连通（1.5 秒超时）。配置缺失时返回 503，其余情况返回 200。
func (s *Server) handleHealth(w http.ResponseWriter) {
	info := healthResponse{OK: true, Config: config.Path()}
	r, err := s.Loader.Load()
	if err != nil {
		info.OK = false
		msg := err.Error()
		info.Error = &msg
		sendJSON(w, http.StatusServiceUnavailable, info)
		return
	}
	models := make([]string, 0, len(r.Models))
	for _, m := range r.Models {
		models = append(models, "freecode/"+m.ID)
	}
	info.Relay = &healthRelay{Origin: r.Origin, BaseURL: r.BaseURL, DefaultModel: r.DefaultModel, Models: models}

	// 实时探测中继：GET /model-fallback，2xx 视为可达。
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, err := s.Client.NewRequest(ctx, http.MethodGet, r.Origin+"/model-fallback", r.APIKey, "", nil)
	if err == nil {
		var resp *http.Response
		resp, err = s.Client.Do(req)
		if err == nil {
			resp.Body.Close()
			info.RelayReachable = resp.StatusCode >= 200 && resp.StatusCode < 300
			err = nil
		}
	}
	if err != nil {
		msg := err.Error()
		if ue, ok := err.(*url.Error); ok {
			msg = ue.Err.Error()
		}
		info.Error = &msg
	}
	sendJSON(w, http.StatusOK, info)
}
