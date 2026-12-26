// freecode-proxy — 把 Anthropic Messages API 请求转发到 freecode 桌面端的本机中继（Go 版，单文件可编译为 exe）。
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

const (
	maxBody       = 16 << 20
	maxImageBytes = 8 << 20
	maxConvs      = 500
)

// version 由构建脚本通过 -ldflags "-X main.version=..." 注入。
var version = "dev"

type modelInfo struct {
	ID    string
	Label string
}

var builtinModels = []modelInfo{
	{ID: "freecode/free", Label: "DeepSeek 4.1 Flash 12-14"},
	{ID: "freecode/muse-ember", Label: "Muse Ember 1.1"},
	{ID: "freecode/gemini-neon", Label: "Gemini Helium"},
}

var builtinKnown = map[string]bool{
	"free": true, "freecode/free": true,
	"muse-ember": true, "freecode/muse-ember": true,
	"gemini-neon": true, "freecode/gemini-neon": true,
	"gpt-astra": true, "freecode/gpt-astra": true,
	"ergo": true, "freecode/ergo": true,
}

type relayInfo struct {
	baseURL      string
	apiKey       string
	origin       string
	defaultModel string
	models       []modelInfo
}

var (
	relayMu    sync.Mutex
	relayCache = struct {
		path  string
		mtime time.Time
		info  *relayInfo
	}{}

	forceModel  string
	enableMedia bool
)

func envOr(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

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

type freecodeProvider struct {
	Settings struct {
		BaseURL string `json:"baseURL"`
		APIKey  string `json:"apiKey"`
	} `json:"settings"`
	Models json.RawMessage `json:"models"`
}

type freecodeConfig struct {
	Model     string                      `json:"model"`
	Providers map[string]freecodeProvider `json:"providers"`
}

func loadRelay() (*relayInfo, error) {
	p := configPath()
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("找不到 freecode 配置: %s（freecode 是否已启动并登录？）", p)
	}

	relayMu.Lock()
	defer relayMu.Unlock()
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
		origin:       u.Scheme + "://" + u.Host,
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

type convStore struct {
	mu    sync.Mutex
	order []string
	times map[string]int64
}

func newConvStore() *convStore {
	return &convStore{times: map[string]int64{}}
}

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

var convIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

func conversationFor(req *http.Request, body map[string]any) string {
	for _, h := range []string{"X-Freecode-Conversation", "X-Session-Id", "X-Conversation-Id"} {
		if v := req.Header.Get(h); convIDRe.MatchString(v) {
			return v
		}
	}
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
	return "ses_" + hex.EncodeToString(sum[:16])
}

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
			switch mime {
			case "image/png", "image/jpeg", "image/webp", "image/gif":
			default:
				continue
			}
			dataStr, _ := src["data"].(string)
			bytesVal, err := base64.StdEncoding.DecodeString(dataStr)
			if err != nil || len(bytesVal) == 0 || len(bytesVal) > maxImageBytes {
				continue
			}
			mediaURL, err := uploadMedia(ctx, r, conversation, mime, bytesVal)
			if err != nil {
				log.Printf("[media] 上传失败，保留 base64: %v", err)
				continue
			}
			b["source"] = map[string]any{"type": "url", "url": mediaURL}
		}
	}
}

func uploadMedia(ctx context.Context, r *relayInfo, conversation, mime string, payload []byte) (string, error) {
	sum := sha256.Sum256(payload)
	u := r.origin + "/model-media?sha256=" + hex.EncodeToString(sum[:])

	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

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
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(presp.Body).Decode(&out); err != nil {
		return "", err
	}
	return out.URL, nil
}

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

func sendError(w http.ResponseWriter, status int, typ, msg string) {
	sendJSON(w, status, map[string]any{
		"type":  "error",
		"error": map[string]string{"type": typ, "message": msg},
	})
}

// readBody 读取请求体，超过 16MB 时返回 http.MaxBytesError。
func readBody(w http.ResponseWriter, req *http.Request) ([]byte, error) {
	return io.ReadAll(http.MaxBytesReader(w, req.Body, maxBody))
}

func isTooLarge(err error) bool {
	var mbe *http.MaxBytesError
	return errors.As(err, &mbe)
}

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

func handleMessages(w http.ResponseWriter, req *http.Request) {
	r, err := loadRelay()
	if err != nil {
		sendError(w, http.StatusServiceUnavailable, "api_error", err.Error())
		return
	}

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

	normalizeModel(body, r)
	conversation := conversationFor(req, body)
	createdAt := convs.createdAt(conversation)
	if enableMedia {
		rewriteImages(req.Context(), r, conversation, body)
	}

	payload, err := json.Marshal(body)
	if err != nil {
		sendError(w, http.StatusBadRequest, "invalid_request_error", "请求体不是合法 JSON")
		return
	}

	started := time.Now()
	upReq, err := http.NewRequestWithContext(req.Context(), http.MethodPost, r.baseURL+"/messages", bytes.NewReader(payload))
	if err != nil {
		sendError(w, http.StatusInternalServerError, "api_error", err.Error())
		return
	}
	upReq.Header.Set("content-type", "application/json")
	upReq.Header.Set("authorization", "Bearer "+r.apiKey)
	upReq.Header.Set("x-freecode-conversation", conversation)
	upReq.Header.Set("x-freecode-conversation-created-at", strconv.FormatInt(createdAt, 10))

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
	log.Printf("[proxy] POST /v1/messages model=%v conv=%s -> %d (%dms)",
		body["model"], conversation, upstream.StatusCode, time.Since(started).Milliseconds())
}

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

type apiModel struct {
	Type        string `json:"type"`
	ID          string `json:"id"`
	DisplayName string `json:"display_name"`
	CreatedAt   string `json:"created_at"`
}

func handleModels(w http.ResponseWriter) {
	list := builtinModels
	if r, err := loadRelay(); err == nil && len(r.models) > 0 {
		list = make([]modelInfo, 0, len(r.models))
		for _, m := range r.models {
			list = append(list, modelInfo{ID: "freecode/" + m.ID, Label: m.Label})
		}
	}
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

type healthRelay struct {
	Origin       string   `json:"origin"`
	BaseURL      string   `json:"baseURL"`
	DefaultModel string   `json:"defaultModel"`
	Models       []string `json:"models"`
}

type healthResponse struct {
	OK             bool         `json:"ok"`
	Config         string       `json:"config"`
	Relay          *healthRelay `json:"relay"`
	RelayReachable bool         `json:"relayReachable"`
	Error          *string      `json:"error"`
}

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

var convs = newConvStore()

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

	forceModel = *model
	if forceModel == "" {
		forceModel = os.Getenv("FREECODE_PROXY_MODEL")
	}
	enableMedia = envOr("FREECODE_PROXY_MEDIA", "1") != "0"
	log.SetFlags(0)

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

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}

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

func atoiOr(s string, def int) int {
	if n, err := strconv.Atoi(s); err == nil {
		return n
	}
	return def
}
