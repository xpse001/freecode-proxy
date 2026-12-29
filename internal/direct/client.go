package direct

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"freecode-proxy/internal/config"
)

const (
	tokenPath        = "/api/auth/oauth2/token"
	serverTimePath   = "/api/auth/freecode/time"
	fundedModelsPath = "/api/workspace/funded-models"
	messagesPath     = "/api/workspace/inference/v1/messages"
	mediaPath        = "/api/workspace/native-model-media"
	modelsCacheTTL   = 60 * time.Second
)

// Options 是创建直连客户端的参数。
type Options struct {
	OwnLogin   bool         // 只用独立凭据文件 ~/.freecode-direct/credentials.json
	Debug      bool         // 打印调试日志（不含凭据）
	AuthOrigin string       // 覆盖认证服务地址（测试用）
	APIOrigin  string       // 覆盖 API 服务地址（测试用）
	HTTP       *http.Client // 覆盖 HTTP 客户端（测试用）
}

// Client 是直连模式的客户端：持有凭据、缓存的访问令牌与机器身份头。
type Client struct {
	authOrigin string
	apiOrigin  string
	http       *http.Client
	ownLogin   bool
	debug      bool

	mu          sync.Mutex
	cred        *Credential
	token       string
	tokenExpiry time.Time
	clock       dpopClock
	identityHdr string
	installID   string
	attestMu    sync.Mutex

	modelsMu     sync.Mutex
	modelsAt     time.Time
	models       []config.Model
	defaultModel string
}

// New 创建直连客户端：不走系统代理、关闭自动解压、不跟随重定向（与 Node 版 fetch 行为一致）。
func New(opts Options) *Client {
	c := &Client{
		authOrigin: opts.AuthOrigin,
		apiOrigin:  opts.APIOrigin,
		http:       opts.HTTP,
		ownLogin:   opts.OwnLogin,
		debug:      opts.Debug,
	}
	if c.authOrigin == "" {
		c.authOrigin = AuthOrigin
	}
	if c.apiOrigin == "" {
		c.apiOrigin = APIOrigin
	}
	if c.http == nil {
		c.http = &http.Client{
			Transport: &http.Transport{
				Proxy:               nil,
				DisableCompression:  true,
				TLSHandshakeTimeout: 15 * time.Second,
				DialContext: (&net.Dialer{
					Timeout:   30 * time.Second,
					KeepAlive: 30 * time.Second,
				}).DialContext,
			},
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	return c
}

// Init 预加载凭据并计算机器身份头，启动时调用可尽早暴露凭据问题。
func (c *Client) Init() error {
	if _, err := c.ensureCredential(); err != nil {
		return err
	}
	_, err := c.identityHeaders()
	return err
}

// CredentialMode 返回当前凭据来源："freecode" 或 "own"。
func (c *Client) CredentialMode() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cred == nil {
		return ""
	}
	return c.cred.Mode
}

// CredentialSource 返回凭据文件路径（用于启动日志与 /health）。
func (c *Client) CredentialSource() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cred != nil && c.cred.Mode == "own" {
		return OwnCredentialPath()
	}
	return FreecodeSessionPath()
}

// ensureCredential 返回当前凭据的副本（首次调用时加载）。
func (c *Client) ensureCredential() (*Credential, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cred == nil {
		cred, err := LoadCredential(c.ownLogin)
		if err != nil {
			return nil, err
		}
		c.cred = cred
	}
	copied := *c.cred
	return &copied, nil
}

// identityHeadersLocked 返回客户端身份头，调用方需持有 c.mu。
func (c *Client) identityHeadersLocked() (map[string]string, error) {
	if c.identityHdr == "" {
		snapshot := normalizeSnapshot(hardwareSnapshot())
		identity := calculateMachineIdentity(snapshot)
		hdr, err := encodeMachineIdentity(identity)
		if err != nil {
			return nil, err
		}
		c.identityHdr = hdr
		if c.debug {
			log.Printf("[direct] 机器身份 quality=%v 组件=%s", identity["quality"], componentKeys(identity["components"]))
		}
	}
	if c.installID == "" {
		c.installID = installationId()
	}
	return map[string]string{
		"user-agent":                  "FreeCode/" + ReleaseVersion,
		"x-freecode-version":          ReleaseVersion,
		"x-freecode-platform":         nodePlatform(),
		"x-freecode-device-label":     "Freecode desktop",
		"x-freecode-installation":     c.installID,
		"x-freecode-machine-identity": c.identityHdr,
	}, nil
}

func (c *Client) identityHeaders() (map[string]string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.identityHeadersLocked()
}

func componentKeys(v any) string {
	m, _ := v.(map[string]any)
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return strings.Join(keys, ",")
}

// ensureToken 返回可用的访问令牌；force 为 true 或令牌临近过期时先刷新。
func (c *Client) ensureToken(ctx context.Context, force bool) (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.cred == nil {
		cred, err := LoadCredential(c.ownLogin)
		if err != nil {
			return "", err
		}
		c.cred = cred
	}
	if !force && c.token != "" && time.Now().Before(c.tokenExpiry.Add(-60*time.Second)) {
		return c.token, nil
	}
	return c.refreshLocked(ctx)
}

// syncServerTimeLocked 在首次刷新前用 /api/auth/freecode/time 校准时钟，调用方需持有 c.mu。
func (c *Client) syncServerTimeLocked(ctx context.Context) {
	if c.clock.isCalibrated() {
		return
	}
	sctx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(sctx, http.MethodHead, c.authOrigin+serverTimePath, nil)
	if err != nil {
		return
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return
	}
	resp.Body.Close()
	c.clock.rememberServerTime(resp.Header)
}

// refreshLocked 用 refresh token 换新的访问令牌，轮换后的 refresh token 回写凭据文件。
// 调用方需持有 c.mu。
func (c *Client) refreshLocked(ctx context.Context) (string, error) {
	cred := c.cred
	if cred.Mode == "freecode" {
		if latest, err := LoadFreecodeCredential(); err == nil && latest.RefreshToken != cred.RefreshToken {
			cred.RefreshToken = latest.RefreshToken
			cred.DpopPrivateJwk = latest.DpopPrivateJwk
			if c.debug {
				log.Printf("[direct] 检测到 freecode 已轮换 refresh token，使用最新凭据")
			}
		}
	}
	key, err := parseDpopKey(cred.DpopPrivateJwk)
	if err != nil {
		return "", err
	}
	ident, err := c.identityHeadersLocked()
	if err != nil {
		return "", err
	}
	c.syncServerTimeLocked(ctx)

	tokenURL := c.authOrigin + tokenPath
	form := url.Values{
		"grant_type":    {"refresh_token"},
		"refresh_token": {cred.RefreshToken},
		"client_id":     {ClientID},
	}.Encode()
	type tokenResponse struct {
		AccessToken  string `json:"access_token"`
		RefreshToken string `json:"refresh_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Error        string `json:"error"`
		DpopReason   string `json:"dpop_reason"`
	}
	doRequest := func() (*http.Response, []byte, tokenResponse, error) {
		proof, err := createDpopProof(key, cred.DpopPrivateJwk, http.MethodPost, tokenURL, "", c.clock.now())
		if err != nil {
			return nil, nil, tokenResponse{}, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, tokenURL, strings.NewReader(form))
		if err != nil {
			return nil, nil, tokenResponse{}, err
		}
		req.Header.Set("accept", "application/json")
		req.Header.Set("content-type", "application/x-www-form-urlencoded")
		for k, v := range ident {
			req.Header.Set(k, v)
		}
		req.Header.Set("dpop", proof)
		if c.debug {
			log.Printf("[direct] POST %s", tokenURL)
		}
		resp, err := c.http.Do(req)
		if err != nil {
			return nil, nil, tokenResponse{}, err
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		var parsed tokenResponse
		_ = json.Unmarshal(body, &parsed)
		return resp, body, parsed, nil
	}

	resp, body, parsed, err := doRequest()
	if err != nil {
		return "", fmt.Errorf("刷新令牌请求失败: %v", err)
	}
	if resp.StatusCode == http.StatusBadRequest && parsed.Error == "invalid_dpop_proof" && parsed.DpopReason == "clock_skew" && c.clock.rememberServerTime(resp.Header) {
		resp, body, parsed, err = doRequest()
		if err != nil {
			return "", fmt.Errorf("刷新令牌请求失败: %v", err)
		}
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		if resp.StatusCode == http.StatusUnauthorized {
			c.clock.calibrateFromDate(resp.Header)
		}
		return "", fmt.Errorf("刷新令牌失败: HTTP %d %s", resp.StatusCode, truncate(string(body), 300))
	}
	if parsed.AccessToken == "" || parsed.ExpiresIn <= 0 {
		return "", fmt.Errorf("刷新令牌响应无效: %s", truncate(string(body), 300))
	}
	if parsed.RefreshToken != "" && parsed.RefreshToken != cred.RefreshToken {
		cred.RefreshToken = parsed.RefreshToken
		if err := SaveCredential(cred); err != nil {
			log.Printf("[direct] 回写轮换后的 refresh token 失败: %v", err)
		} else if c.debug {
			log.Printf("[direct] refresh token 已轮换并回写")
		}
	}
	c.token = parsed.AccessToken
	c.tokenExpiry = time.Now().Add(time.Duration(parsed.ExpiresIn) * time.Second)
	return c.token, nil
}

// do 发起一次带 DPoP 的 API 请求；401 时强制刷新令牌并重试一次。
func (c *Client) do(ctx context.Context, method, pathname string, body []byte, contentType string, extra map[string]string) (*http.Response, error) {
	cred, err := c.ensureCredential()
	if err != nil {
		return nil, err
	}
	key, err := parseDpopKey(cred.DpopPrivateJwk)
	if err != nil {
		return nil, err
	}
	target := c.apiOrigin + pathname
	attempt := func(token string) (*http.Response, error) {
		proof, err := createDpopProof(key, cred.DpopPrivateJwk, method, target, token, c.clock.now())
		if err != nil {
			return nil, err
		}
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, target, reader)
		if err != nil {
			return nil, err
		}
		ident, err := c.identityHeaders()
		if err != nil {
			return nil, err
		}
		req.Header.Set("accept", "application/json")
		for k, v := range ident {
			req.Header.Set(k, v)
		}
		req.Header.Set("authorization", "DPoP "+token)
		req.Header.Set("dpop", proof)
		if body != nil {
			if contentType == "" {
				contentType = "application/json"
			}
			req.Header.Set("content-type", contentType)
		}
		for k, v := range extra {
			req.Header.Set(k, v)
		}
		if c.debug {
			log.Printf("[direct] %s %s", method, target)
		}
		return c.http.Do(req)
	}
	token, err := c.ensureToken(ctx, false)
	if err != nil {
		return nil, err
	}
	resp, err := attempt(token)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode == http.StatusUnauthorized {
		io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		resp.Body.Close()
		token, err = c.ensureToken(ctx, true)
		if err != nil {
			return nil, err
		}
		resp, err = attempt(token)
		if err != nil {
			return nil, err
		}
	}
	return resp, nil
}

// Messages 调用 /api/workspace/inference/v1/messages，返回上游响应（调用方负责关闭 Body）。
//
// 新版上游的 desktop_client_required 门禁检查的是请求是否采用桌面引擎的
// 可恢复推理协议（引擎 User-Agent、resumable/inference-progress 头、gzip +
// freecode_attempt 封装），与 TPM 设备证明无关。因此这里始终按引擎格式发送，
// 并把 NDJSON 进度包络解码回最终的 Anthropic JSON / SSE 响应。
func (c *Client) Messages(ctx context.Context, body map[string]any, conversation string, createdAt int64) (*http.Response, error) {
	attemptID := randomUUID()
	attemptAt := c.clock.now().UnixMilli()
	payload, err := encodeAttemptBody(body, attemptID, attemptAt)
	if err != nil {
		return nil, err
	}
	headers := map[string]string{
		"user-agent":                         engineUserAgent,
		"x-freecode-conversation":            conversation,
		"x-freecode-conversation-created-at": strconv.FormatInt(createdAt, 10),
		"x-freecode-surface":                 "desktop",
		"x-freecode-attention":               "away",
		"x-freecode-desktop-funded-catalog":  "1",
		"x-freecode-inference-progress":      "1",
		"accept-encoding":                    "identity",
		"x-freecode-resumable":               "1",
		"x-freecode-resume-id":               attemptID,
		"x-freecode-resume-protocol":         "2",
		"x-freecode-resume-created-at":       strconv.FormatInt(attemptAt, 10),
		"content-encoding":                   "gzip",
	}
	resp, err := c.do(ctx, http.MethodPost, messagesPath, payload, "application/json", headers)
	if err != nil {
		return nil, err
	}
	decoded, err := decodeInferenceProgress(resp)
	if err != nil {
		if c.debug {
			log.Printf("[direct] 推理进度包络解码失败: %v", err)
		}
		return nil, err
	}
	return decoded, nil
}

// FundedModels 返回当前账号可用的模型清单与默认模型（60 秒缓存）。
func (c *Client) FundedModels(ctx context.Context) ([]config.Model, string, error) {
	c.modelsMu.Lock()
	if len(c.models) > 0 && time.Since(c.modelsAt) < modelsCacheTTL {
		models, def := c.models, c.defaultModel
		c.modelsMu.Unlock()
		return models, def, nil
	}
	c.modelsMu.Unlock()

	resp, err := c.do(ctx, http.MethodGet, fundedModelsPath, nil, "", map[string]string{"x-freecode-ember-fallback-v1": "1"})
	if err != nil {
		return nil, "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return nil, "", fmt.Errorf("funded-models 失败: HTTP %d %s", resp.StatusCode, truncate(string(body), 300))
	}
	var parsed struct {
		Models []struct {
			ID    string `json:"id"`
			Label string `json:"label"`
		} `json:"models"`
		DefaultModel string `json:"defaultModel"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&parsed); err != nil {
		return nil, "", fmt.Errorf("解析 funded-models 失败: %v", err)
	}
	models := make([]config.Model, 0, len(parsed.Models))
	for _, m := range parsed.Models {
		if m.ID == "" {
			continue
		}
		label := m.Label
		if label == "" {
			label = m.ID
		}
		models = append(models, config.Model{ID: m.ID, Label: label})
	}
	if len(models) == 0 {
		return nil, "", errors.New("funded-models 返回空列表")
	}
	def := parsed.DefaultModel
	if def == "" {
		def = "free"
	}
	c.modelsMu.Lock()
	c.models, c.modelsAt, c.defaultModel = models, time.Now(), def
	c.modelsMu.Unlock()
	return models, def, nil
}

// UploadMedia 把图片上传到 /api/workspace/native-model-media，返回可引用的 URL。
func (c *Client) UploadMedia(ctx context.Context, conversation, mime string, payload []byte) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	sum := sha256.Sum256(payload)
	pathname := mediaPath + "?sha256=" + hex.EncodeToString(sum[:])
	headers := map[string]string{"x-freecode-conversation": conversation}
	head, err := c.do(ctx, http.MethodHead, pathname, nil, "", headers)
	if err != nil {
		return "", err
	}
	head.Body.Close()
	if head.StatusCode >= 200 && head.StatusCode < 300 {
		loc := head.Header.Get("location")
		if strings.HasPrefix(loc, "https://") {
			return loc, nil
		}
		return "", errors.New("invalid media location")
	}
	if head.StatusCode != http.StatusNotFound {
		return "", fmt.Errorf("lookup HTTP %d", head.StatusCode)
	}
	put, err := c.do(ctx, http.MethodPut, pathname, payload, mime, headers)
	if err != nil {
		return "", err
	}
	defer put.Body.Close()
	if put.StatusCode < 200 || put.StatusCode >= 300 {
		return "", fmt.Errorf("upload HTTP %d", put.StatusCode)
	}
	var out struct {
		URL string `json:"url"`
	}
	if err := json.NewDecoder(put.Body).Decode(&out); err != nil {
		return "", err
	}
	if !strings.HasPrefix(out.URL, "https://") {
		return "", errors.New("invalid media url")
	}
	return out.URL, nil
}

// Health 返回直连模式的健康信息：凭据来源、模型清单与错误。
func (c *Client) Health(ctx context.Context) map[string]any {
	info := map[string]any{
		"ok":         true,
		"mode":       "direct",
		"apiOrigin":  c.apiOrigin,
		"credential": c.CredentialSource(),
	}
	models, def, err := c.FundedModels(ctx)
	if err != nil {
		info["ok"] = false
		info["error"] = err.Error()
		return info
	}
	ids := make([]string, 0, len(models))
	for _, m := range models {
		ids = append(ids, "freecode/"+m.ID)
	}
	info["models"] = ids
	info["defaultModel"] = "freecode/" + strings.TrimPrefix(def, "freecode/")
	return info
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "…"
}
