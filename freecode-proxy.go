// freecode-proxy — 把 Anthropic Messages API 请求转发到 freecode 桌面端的本机中继（Go 版，单文件可编译为 exe）。
//
// 请求链路：
//
//	客户端 ──► freecode-proxy ──► freecode 本机中继 (/v1) ──► 模型
//
// 代理本身不持有凭证：每次转发前从 freecode 的本地配置读取中继地址与 relayKey，
// 注入 Authorization: Bearer <relayKey> 后把请求原样转发，并把响应（含 SSE 流）逐块回写。
//
// 提供的端点：
//
//	POST /v1/messages              转发到中继（流式 SSE 原样透传）
//	POST /v1/messages/count_tokens 本地粗估 input_tokens，不调用上游
//	GET  /v1/models                模型列表（优先读 freecode 配置，读不到用内置列表）
//	GET  /health                   配置路径、中继信息与连通性
//
// 文件按以下顺序组织：常量与版本 → 模型定义 → 中继配置 → 会话 → 媒体上传 → HTTP 工具 → 处理器 → 路由与入口。
//
// 用法:
//
//	freecode-proxy.exe [--port 8787] [--host 127.0.0.1] [--model freecode/free]
//
// 环境变量:
//
//	FREECODE_PROXY_PORT     监听端口（默认 8787）
//	FREECODE_PROXY_HOST     监听地址（默认 127.0.0.1）
//	FREECODE_PROXY_MODEL    强制覆盖请求里的 model
//	FREECODE_PROXY_MEDIA    设为 0 关闭 base64 图片上传改写（默认开启）
//	FREECODE_PROXY_CONFIG   覆盖 freecode 配置文件路径（默认自动定位）
//	FREECODE_HOME           同 freecode 运行时，覆盖数据根目录
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// ---- 常量与版本 ----

const (
	maxBody       = 16 << 20 // 请求体上限 16MB，超出返回 413
	maxImageBytes = 8 << 20  // 单张 base64 图片解码后的上限 8MB，超出则保留原样
	maxConvs      = 500      // 会话创建时间缓存的最大条数，超出按 FIFO 淘汰
)

// version 由构建脚本通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

// ---- 模型定义 ----

// modelInfo 是一条模型信息：ID 为模型标识，Label 为展示名。
type modelInfo struct {
	ID    string
	Label string
}

// builtinModels 是读不到 freecode 配置时 /v1/models 的回退列表。
var builtinModels = []modelInfo{
	{ID: "freecode/free", Label: "DeepSeek 4.1 Flash 12-14"},
	{ID: "freecode/muse-ember", Label: "Muse Ember 1.1"},
	{ID: "freecode/gemini-neon", Label: "Gemini Helium"},
}

// builtinKnown 是内置的已知模型名（带或不带 freecode/ 前缀都算），
// 用于判断请求里的 model 是否需要降级为默认模型。
var builtinKnown = map[string]bool{
	"free": true, "freecode/free": true,
	"muse-ember": true, "freecode/muse-ember": true,
	"gemini-neon": true, "freecode/gemini-neon": true,
	"gpt-astra": true, "freecode/gpt-astra": true,
	"ergo": true, "freecode/ergo": true,
}

// ---- 中继配置 ----

// relayInfo 是从 freecode 配置解析出的中继信息，一次请求转发所需的全部参数。
type relayInfo struct {
	baseURL      string      // 中继地址，如 http://127.0.0.1:50650/v1（已去掉末尾斜杠）
	apiKey       string      // 中继密钥（relayKey），转发时注入 Authorization: Bearer
	origin       string      // 中继的 scheme://host，用于访问 /model-media、/model-fallback 等非 /v1 路径
	defaultModel string      // 请求未指定模型或模型未知时的默认模型
	models       []modelInfo // 配置里声明的模型清单（保持书写顺序）
}

var (
	// relayMu 保护 relayCache；loadRelay 会被多个请求并发调用。
	relayMu sync.Mutex
	// relayCache 按「路径 + mtime」缓存最近一次解析结果，freecode 重启换端口后自动失效重读。
	relayCache = struct {
		path  string
		mtime time.Time
		info  *relayInfo
	}{}

	forceModel  string // 非空时强制覆盖所有请求的 model（--model 或 FREECODE_PROXY_MODEL）
	enableMedia bool   // 是否把 base64 图片上传到中继并改写为 url（FREECODE_PROXY_MEDIA != "0"）
)

// freecodeProvider 是配置里 providers.freecode 一节：settings 提供中继地址与密钥，
// models 保留原始 JSON，以便按书写顺序解析（见 parseModels）。
type freecodeProvider struct {
	Settings struct {
		BaseURL string `json:"baseURL"`
		APIKey  string `json:"apiKey"`
	} `json:"settings"`
	Models json.RawMessage `json:"models"`
}

// freecodeConfig 是 freecode 配置文件（opencode.json）里代理关心的字段。
type freecodeConfig struct {
	Model     string                      `json:"model"`
	Providers map[string]freecodeProvider `json:"providers"`
}

// envOr 返回环境变量 key 的值，未设置或为空时返回 def。
func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

// configPath 返回 freecode 配置文件路径：
// 优先 FREECODE_PROXY_CONFIG；其次 FREECODE_HOME/config/opencode/opencode.json；
// 默认 ~/.freecode/native/desktop/config/opencode/opencode.json。
func configPath() string {
	if p := os.Getenv("FREECODE_PROXY_CONFIG"); p != "" {
		return p
	}
	home, _ := os.UserHomeDir()
	dataRoot := filepath.Join(home, ".freecode", "native")
	root := filepath.Join(dataRoot, "desktop")
	if h := os.Getenv("FREECODE_HOME"); h != "" {
		root = h
	}
	return filepath.Join(root, "config", "opencode", "opencode.json")
}

// loadRelay 读取并解析 freecode 配置，返回当前可用的中继信息。
//
// 结果按「路径 + mtime」缓存：配置没变时直接返回缓存；freecode 重启换了端口后
// 文件 mtime 变化，下一次请求会自动重读，无需重启代理。
// baseURL 必须是本机回环地址（127.0.0.1 / localhost），避免把 relayKey 发到外部主机。
func loadRelay() (*relayInfo, error) {
	p := configPath()
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("找不到 freecode 配置: %s（freecode 是否已启动并登录？）", p)
	}

	relayMu.Lock()
	defer relayMu.Unlock()
	// 命中缓存：路径与修改时间都没变，直接复用上次解析结果。
	if relayCache.path == p && relayCache.mtime.Equal(st.ModTime()) && relayCache.info != nil {
		return relayCache.info, nil
	}

	raw, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("读取 freecode 配置失败: %s: %v", p, err)
	}
	var cfg freecodeConfig
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("读取 freecode 配置失败: %s: %v", p, err)
	}
	prov, ok := cfg.Providers["freecode"]
	if !ok {
		return nil, errors.New("配置里缺少 providers.freecode.settings.baseURL / apiKey")
	}
	baseURL, apiKey := prov.Settings.BaseURL, prov.Settings.APIKey
	if baseURL == "" || apiKey == "" {
		return nil, errors.New("配置里缺少 providers.freecode.settings.baseURL / apiKey")
	}
	// 只信任本机中继：relayKey 只会发给 127.0.0.1 / localhost。
	u, err := url.Parse(baseURL)
	if err != nil || (u.Hostname() != "127.0.0.1" && u.Hostname() != "localhost") {
		return nil, fmt.Errorf("baseURL 不是本机中继: %s", baseURL)
	}
	defaultModel := cfg.Model
	if defaultModel == "" {
		defaultModel = "freecode/free"
	}
	info := &relayInfo{
		baseURL:      strings.TrimRight(baseURL, "/"),
		apiKey:       apiKey,
		origin:       u.Scheme + "://" + u.Host, // 去掉 /v1 等路径，只保留 scheme://host
		defaultModel: defaultModel,
		models:       parseModels(prov.Models),
	}
	relayCache.path, relayCache.mtime, relayCache.info = p, st.ModTime(), info
	return info, nil
}

// parseModels 按配置里的书写顺序解析 models 对象，保持与 /v1/models 输出顺序一致。
func parseModels(raw json.RawMessage) []modelInfo {
	if len(raw) == 0 {
		return nil
	}
	// 逐 token 读取对象键，而不是反序列化到 map（map 会丢失顺序）。
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	var out []modelInfo
	for dec.More() {
		keyTok, err := dec.Token()
		if err != nil {
			return out
		}
		id, ok := keyTok.(string)
		if !ok {
			return out
		}
		var v struct {
			Name string `json:"name"`
		}
		if err := dec.Decode(&v); err != nil {
			return out
		}
		label := v.Name
		if label == "" {
			label = id
		}
		out = append(out, modelInfo{ID: id, Label: label})
	}
	return out
}

// isKnownModel 判断请求里的模型名是否被接受：内置清单或配置清单里出现过即可，
// 配置里的模型同时接受带/不带 freecode/ 前缀两种写法。
func isKnownModel(name string, r *relayInfo) bool {
	if builtinKnown[name] {
		return true
	}
	for _, m := range r.models {
		if name == m.ID || name == "freecode/"+m.ID {
			return true
		}
	}
	return false
}

// normalizeModel 就地修正请求体里的 model 与 max_tokens：
//   - 设置了 forceModel 时无条件覆盖；
//   - model 缺失或不在已知清单里时降级为默认模型（未知模型会打一行日志）；
//   - 未传 max_tokens 时补 8192，避免上游因缺少必填字段报错。
func normalizeModel(body map[string]any, r *relayInfo) {
	if forceModel != "" {
		body["model"] = forceModel
	} else {
		name, _ := body["model"].(string)
		switch {
		case name == "":
			body["model"] = r.defaultModel
		case !isKnownModel(name, r):
			log.Printf("[model] %s -> %s", name, r.defaultModel)
			body["model"] = r.defaultModel
		}
	}
	if _, ok := body["max_tokens"]; !ok {
		body["max_tokens"] = json.Number("8192")
	}
}

// ---- 会话 ----

// convStore 记录每个会话首次出现的时间（Unix 毫秒），
// 通过 x-freecode-conversation-created-at 传给中继。
// 容量上限 maxConvs，超出后按插入顺序（FIFO）淘汰最老的会话。
type convStore struct {
	mu    sync.Mutex
	order []string         // 插入顺序，用于淘汰
	times map[string]int64 // 会话 ID -> 首次出现时间（Unix 毫秒）
}

// newConvStore 创建一个空的会话存储。
func newConvStore() *convStore {
	return &convStore{times: map[string]int64{}}
}

// createdAt 返回会话 id 的首次出现时间；首次见到时记录当前时间并返回。
// 超过 maxConvs 时淘汰最早插入的会话。
func (c *convStore) createdAt(id string) int64 {
	c.mu.Lock()
	defer c.mu.Unlock()
	if t, ok := c.times[id]; ok {
		return t
	}
	now := time.Now().UnixMilli()
	c.times[id] = now
	c.order = append(c.order, id)
	if len(c.order) > maxConvs {
		old := c.order[0]
		c.order = c.order[1:]
		delete(c.times, old)
	}
	return now
}

// convIDRe 是合法的会话 ID 格式：字母数字开头，总长 1-128，可含 . _ : -。
var convIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// conversationFor 决定一次请求归属的会话 ID：
//  1. 优先使用请求头 X-Freecode-Conversation / X-Session-Id / X-Conversation-Id（格式合法才采用）；
//  2. 否则用「首条 user 消息的 content + system 前 2000 字节」的 SHA-256 派生稳定 ID，
//     同一段对话的后续请求会自然落到同一个会话。
func conversationFor(req *http.Request, body map[string]any) string {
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

// ---- 媒体上传 ----

// upstreamClient 是所有访问本机中继的请求共用的 HTTP 客户端：
//   - Proxy 为 nil：只连本机中继，不走系统代理；
//   - DisableCompression：关闭自动解压，避免缓冲 SSE 流；
//   - 只设拨号超时，不设总超时，流式响应可以一直持续。
var upstreamClient = &http.Client{
	Transport: &http.Transport{
		Proxy:              nil, // 只连本机中继，不走系统代理
		DisableCompression: true,
		DialContext: (&net.Dialer{
			Timeout:   10 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
	},
}

// rewriteImages 把 base64 图片上传到中继的 /model-media，成功后替换为 url 形式。
//
// 只处理 messages[].content[] 里 type=image 且 source.type=base64 的块；
// mime 仅限 png/jpeg/webp/gif，解码后 1 字节到 8MB 之间。
// 任何一步失败都保留原始 base64 继续转发，不影响请求本身。
func rewriteImages(ctx context.Context, r *relayInfo, conversation string, body map[string]any) {
	msgs, ok := body["messages"].([]any)
	if !ok {
		return
	}
	for _, m := range msgs {
		mm, ok := m.(map[string]any)
		if !ok {
			continue
		}
		content, ok := mm["content"].([]any)
		if !ok {
			continue
		}
		for _, blk := range content {
			b, ok := blk.(map[string]any)
			if !ok || b["type"] != "image" {
				continue
			}
			src, ok := b["source"].(map[string]any)
			if !ok || src["type"] != "base64" {
				continue
			}
			mime, _ := src["media_type"].(string)
			// 只上传中继支持的图片格式。
			switch mime {
			case "image/png", "image/jpeg", "image/webp", "image/gif":
			default:
				continue
			}
			dataStr, _ := src["data"].(string)
			bytesVal, err := base64.StdEncoding.DecodeString(dataStr)
			// 解码失败、空数据或超过 8MB 的图片保持原样。
			if err != nil || len(bytesVal) == 0 || len(bytesVal) > maxImageBytes {
				continue
			}
			mediaURL, err := uploadMedia(ctx, r, conversation, mime, bytesVal)
			if err != nil {
				log.Printf("[media] 上传失败，保留 base64: %v", err)
				continue
			}
			// 上传成功：把 base64 块改写为中继可直接引用的 url 形式。
			b["source"] = map[string]any{"type": "url", "url": mediaURL}
		}
	}
}

// uploadMedia 把一张图片上传到中继的 /model-media，返回可引用的 URL。
//
// 以内容的 SHA-256 作为去重键：先 HEAD 查询，命中（2xx）直接返回 Location；
// 404 时再 PUT 上传，取响应 JSON 里的 url。单次上传整体限时 15 秒。
func uploadMedia(ctx context.Context, r *relayInfo, conversation, mime string, payload []byte) (string, error) {
	sum := sha256.Sum256(payload)
	u := r.origin + "/model-media?sha256=" + hex.EncodeToString(sum[:])

	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// 第一步：HEAD 查重，中继已有这张图时直接复用。
	head, err := http.NewRequestWithContext(cctx, http.MethodHead, u, nil)
	if err != nil {
		return "", err
	}
	head.Header.Set("authorization", "Bearer "+r.apiKey)
	head.Header.Set("x-freecode-conversation", conversation)
	resp, err := upstreamClient.Do(head)
	if err != nil {
		return "", err
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return resp.Header.Get("location"), nil
	case resp.StatusCode != http.StatusNotFound:
		return "", fmt.Errorf("lookup HTTP %d", resp.StatusCode)
	}

	// 第二步：中继没有这张图，PUT 上传二进制。
	put, err := http.NewRequestWithContext(cctx, http.MethodPut, u, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	put.Header.Set("authorization", "Bearer "+r.apiKey)
	put.Header.Set("x-freecode-conversation", conversation)
	put.Header.Set("content-type", mime)
	presp, err := upstreamClient.Do(put)
	if err != nil {
		return "", err
	}
	defer presp.Body.Close()
	if presp.StatusCode < 200 || presp.StatusCode >= 300 {
		return "", fmt.Errorf("upload HTTP %d", presp.StatusCode)
	}
	// 上传成功，响应体形如 {"url": "https://..."}。
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(presp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.URL, nil
}

// ---- HTTP 工具 ----

// sendJSON 写出一个 JSON 响应：固定 content-type 与 no-store，序列化失败时返回 500。
func sendJSON(w http.ResponseWriter, status int, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("content-type", "application/json; charset=utf-8")
	w.Header().Set("cache-control", "no-store")
	w.WriteHeader(status)
	w.Write(b)
}

// sendError 按 Anthropic 的错误格式写出响应：
// {"type":"error","error":{"type":typ,"message":msg}}。
func sendError(w http.ResponseWriter, status int, typ, msg string) {
	sendJSON(w, status, map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}

// readBody 读取请求体，超过 16MB 时返回 http.MaxBytesError（调用方用 isTooLarge 判断）。
func readBody(w http.ResponseWriter, req *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
}

// isTooLarge 判断错误是否来自 readBody 的 16MB 上限。
func isTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

// decodeObject 把请求体解析为 JSON 对象。
// 使用 UseNumber 保留数字字面量，避免大整数被解成 float64 丢精度；
// 顶层不是对象（数组、字符串、null 等）时返回错误。
func decodeObject(raw []byte) (map[string]any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	obj, ok := v.(map[string]any)
	if !ok {
		return nil, errors.New("请求体必须是 JSON 对象")
	}
	return obj, nil
}

// ---- 处理器 ----

// handleMessages 处理 POST /v1/messages，是代理的核心转发流程：
//
//	读中继配置 → 读请求体 → 归一化模型 → 计算会话 ID → 改写图片 → 转发到中继 → 流式回写响应
//
// 错误映射：配置缺失 503、请求体超限 413、非法 JSON 400、中继不可达 502。
func handleMessages(w http.ResponseWriter, req *http.Request) {
	// 1. 读取中继配置（带 mtime 缓存，freecode 重启后自动重读）。
	r, err := loadRelay()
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
	normalizeModel(body, r)
	// 4. 确定会话 ID 及其首次出现时间。
	conversation := conversationFor(req, body)
	createdAt := convs.createdAt(conversation)
	// 5. 可选：把 base64 图片上传到中继并改写为 url。
	if enableMedia {
		rewriteImages(req.Context(), r, conversation, body)
	}

	// 6. 重新序列化后转发（map 键会按字典序输出，对 JSON 语义无影响）。
	payload, err := json.Marshal(body)
	if err != nil {
		sendError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON")
		return
	}

	started := time.Now()
	// 7. 构造上游请求：注入 relayKey 与会话头。
	upReq, err := http.NewRequestWithContext(req.Context(), http.MethodPost, r.baseURL+"/messages", bytes.NewReader(payload))
	if err != nil {
		sendError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}
	upReq.Header.Set("content-type", "application/json")
	upReq.Header.Set("authorization", "Bearer "+r.apiKey)
	upReq.Header.Set("x-freecode-conversation", conversation)
	upReq.Header.Set("x-freecode-conversation-created-at", strconv.FormatInt(createdAt, 10))

	// 8. 发起转发；中继不可达时返回 502 并提示原因。
	upstream, err := upstreamClient.Do(upReq)
	if err != nil {
		if req.Context().Err() != nil {
			return // 客户端已断开
		}
		reason := err.Error()
		if ue, ok := err.(*url.Error); ok {
			reason = ue.Err.Error()
		}
		log.Printf("[proxy] 中继不可达 (%s): %s", r.origin, reason)
		sendError(w, http.StatusBadGateway, "api_error",
			fmt.Sprintf("无法连接 freecode 本机中继 (%s): %s。请确认 freecode 正在运行；若刚重启过，代理会自动重读配置。", r.origin, reason))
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
	buf := make([]byte, 32*1024)
	for {
		n, rerr := upstream.Body.Read(buf)
		if n > 0 {
			if _, werr := w.Write(buf[:n]); werr != nil {
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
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
		body["model"], conversation, upstream.StatusCode, time.Since(started).Milliseconds())
}

// handleCountTokens 处理 POST /v1/messages/count_tokens。
// 不调用上游，只把请求体重新序列化后按「字符数 / 4 向上取整」粗估 input_tokens，最小为 1。
func handleCountTokens(w http.ResponseWriter, req *http.Request) {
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
func handleModels(w http.ResponseWriter) {
	list := builtinModels
	if r, err := loadRelay(); err == nil && len(r.models) > 0 {
		list = make([]modelInfo, 0, len(r.models))
		for _, m := range r.models {
			list = append(list, modelInfo{ID: "freecode/" + m.ID, Label: m.Label})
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
func handleHealth(w http.ResponseWriter) {
	info := healthResponse{OK: true, Config: configPath()}
	r, err := loadRelay()
	if err != nil {
		info.OK = false
		msg := err.Error()
		info.Error = &msg
		sendJSON(w, http.StatusServiceUnavailable, info)
		return
	}
	models := make([]string, 0, len(r.models))
	for _, m := range r.models {
		models = append(models, "freecode/"+m.ID)
	}
	info.Relay = &healthRelay{Origin: r.origin, BaseURL: r.baseURL, DefaultModel: r.defaultModel, Models: models}

	// 实时探测中继：GET /model-fallback，2xx 视为可达。
	ctx, cancel := context.WithTimeout(context.Background(), 1500*time.Millisecond)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.origin+"/model-fallback", nil)
	if err == nil {
		req.Header.Set("authorization", "Bearer "+r.apiKey)
		var resp *http.Response
		resp, err = upstreamClient.Do(req)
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

// ---- 路由与入口 ----

// normalizePath 归一化请求路径，兼容客户端自动拼接 /v1 的各种写法：
//   - 去掉末尾斜杠；
//   - 折叠重复的 /v1 前缀（/v1/v1/messages → /v1/messages）；
//   - 把裸的 /messages、/messages/count_tokens、/models 补成 /v1/...。
func normalizePath(p string) string {
	p = strings.TrimRight(p, "/")
	if p == "" {
		p = "/"
	}
	for strings.HasPrefix(p, "/v1/v1") {
		p = p[3:]
	}
	switch p {
	case "/messages", "/messages/count_tokens", "/models":
		p = "/v1" + p
	}
	return p
}

// convs 是全局会话存储，供 handleMessages 记录会话首次出现时间。
var convs = newConvStore()

// main 解析命令行参数、组装路由、监听端口并处理优雅退出。
func main() {
	fs := flag.NewFlagSet("freecode-proxy", flag.ContinueOnError)
	fs.SetOutput(os.Stdout)
	port := fs.Int("port", atoiOr(envOr("FREECODE_PROXY_PORT", "8787"), 8787), "监听端口（默认 8787，或 FREECODE_PROXY_PORT）")
	host := fs.String("host", envOr("FREECODE_PROXY_HOST", "127.0.0.1"), "监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）")
	model := fs.String("model", "", "强制覆盖请求里的 model（默认按 freecode 配置里的模型列表透传，未知模型映射为默认模型）")
	showVersion := fs.Bool("version", false, "显示版本号")
	fs.Usage = func() {
		fmt.Print(`freecode-proxy — Anthropic Messages API -> freecode 本机中继

用法: freecode-proxy [选项]

选项:
  --port <n>     监听端口（默认 8787，或 FREECODE_PROXY_PORT）
  --host <addr>  监听地址（默认 127.0.0.1，或 FREECODE_PROXY_HOST）
  --model <id>   强制覆盖请求里的 model（默认按 freecode 配置里的模型列表透传，未知模型映射为默认模型）
  --version      显示版本号
  -h, --help     显示帮助

端点:
  POST /v1/messages              转发到 freecode 中继（流式 SSE 原样透传）
  POST /v1/messages/count_tokens 本地估算 input_tokens
  GET  /v1/models                列出内置模型
  GET  /health                   查看中继配置与连通性
`)
	}
	if err := fs.Parse(os.Args[1:]); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			os.Exit(0)
		}
		os.Exit(2)
	}
	if *showVersion {
		fmt.Printf("freecode-proxy %s\n", version)
		return
	}

	// 强制模型：命令行参数优先，其次环境变量。
	forceModel = *model
	if forceModel == "" {
		forceModel = os.Getenv("FREECODE_PROXY_MODEL")
	}
	// 图片改写默认开启，FREECODE_PROXY_MEDIA=0 关闭。
	enableMedia = envOr("FREECODE_PROXY_MEDIA", "1") != "0"
	log.SetFlags(0)

	// 所有路径先归一化再分发；方法不匹配或未知路径返回 404。
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, req *http.Request) {
		path := normalizePath(req.URL.Path)
		switch {
		case req.Method == http.MethodPost && path == "/v1/messages":
			handleMessages(w, req)
		case req.Method == http.MethodPost && path == "/v1/messages/count_tokens":
			handleCountTokens(w, req)
		case req.Method == http.MethodGet && path == "/v1/models":
			handleModels(w)
		case req.Method == http.MethodGet && path == "/health":
			handleHealth(w)
		default:
			sendError(w, http.StatusNotFound, "not_found_error", fmt.Sprintf("未知路由: %s %s", req.Method, path))
		}
	})

	// 监听端口；被占用时给出明确提示。
	addr := net.JoinHostPort(*host, strconv.Itoa(*port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		if strings.Contains(err.Error(), "Only one usage") || strings.Contains(err.Error(), "address already in use") {
			log.Printf("端口 %d 已被占用，换一个端口: --port <n>", *port)
		} else {
			log.Printf("代理启动失败: %v", err)
		}
		os.Exit(1)
	}

	// 只设 ReadHeaderTimeout，不设读写总超时，避免截断长连接上的 SSE 流。
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

	// 启动信息：监听地址、配置路径、中继地址与掩码后的 relayKey。
	fmt.Printf("freecode-proxy 已启动: http://%s\n", addr)
	fmt.Printf("配置文件: %s\n", configPath())
	if r, err := loadRelay(); err == nil {
		masked := "***"
		if len(r.apiKey) > 12 {
			masked = r.apiKey[:6] + "…" + r.apiKey[len(r.apiKey)-4:]
		}
		fmt.Printf("中继地址: %s\n", r.baseURL)
		fmt.Printf("已读取 relayKey: %s（转发时自动带 Authorization: Bearer <relayKey>）\n", masked)
	} else {
		log.Printf("[warn] %v", err)
	}
	fmt.Println("把其他框架的 Anthropic base URL 指向上面的地址，模型填 freecode/free，API Key 随便填。")

	// 收到 Ctrl+C / SIGTERM 后停止接收新请求，最多等 5 秒让在途请求结束。
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		srv.Shutdown(shutdownCtx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Printf("代理启动失败: %v", err)
		os.Exit(1)
	}
}

// atoiOr 把字符串解析为整数，失败时返回 def。
func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
