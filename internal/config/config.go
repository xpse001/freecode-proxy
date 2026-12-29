// Package config 负责定位、读取并缓存 freecode 的本地配置，
// 解析出访问本机中继所需的地址与密钥。
package config

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// Model 是一条模型信息：ID 为模型标识，Label 为展示名。
type Model struct {
	ID    string
	Label string
}

// Relay 是从 freecode 配置解析出的中继信息，一次请求转发所需的全部参数。
type Relay struct {
	BaseURL      string  // 中继地址，如 http://127.0.0.1:50650/v1（已去掉末尾斜杠）
	APIKey       string  // 中继密钥（relayKey），转发时注入 Authorization: Bearer
	Origin       string  // 中继的 scheme://host，用于访问 /model-media、/model-fallback 等非 /v1 路径
	DefaultModel string  // 请求未指定模型或模型未知时的默认模型
	Models       []Model // 配置里声明的模型清单（保持书写顺序）
}

// Path 返回 freecode 配置文件路径：
// 优先 FREECODE_PROXY_CONFIG；其次 FREECODE_HOME/config/opencode/opencode.json；
// 默认 ~/.freecode/native/desktop/config/opencode/opencode.json。
func Path() string {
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

// Loader 读取并缓存 freecode 配置。
//
// 结果按「路径 + mtime」缓存：配置没变时直接返回缓存；freecode 重启换了端口后
// 文件 mtime 变化，下一次请求会自动重读，无需重启代理。
// Loader 可被多个 goroutine 并发调用。
type Loader struct {
	mu    sync.Mutex
	path  string
	mtime time.Time
	relay *Relay
}

// Load 读取并解析 freecode 配置，返回当前可用的中继信息。
// baseURL 必须是本机回环地址（127.0.0.1 / localhost），避免把 relayKey 发到外部主机。
func (l *Loader) Load() (*Relay, error) {
	p := Path()
	st, err := os.Stat(p)
	if err != nil {
		return nil, fmt.Errorf("找不到 freecode 配置: %s（freecode 是否已启动并登录？）", p)
	}

	l.mu.Lock()
	defer l.mu.Unlock()
	// 命中缓存：路径与修改时间都没变，直接复用上次解析结果。
	if l.path == p && l.mtime.Equal(st.ModTime()) && l.relay != nil {
		return l.relay, nil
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
	info := &Relay{
		BaseURL:      strings.TrimRight(baseURL, "/"),
		APIKey:       apiKey,
		Origin:       u.Scheme + "://" + u.Host, // 去掉 /v1 等路径，只保留 scheme://host
		DefaultModel: defaultModel,
		Models:       parseModels(prov.Models),
	}
	l.path, l.mtime, l.relay = p, st.ModTime(), info
	return info, nil
}

// parseModels 按配置里的书写顺序解析 models 对象，保持与 /v1/models 输出顺序一致。
func parseModels(raw json.RawMessage) []Model {
	if len(raw) == 0 {
		return nil
	}
	// 逐 token 读取对象键，而不是反序列化到 map（map 会丢失顺序）。
	dec := json.NewDecoder(bytes.NewReader(raw))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return nil
	}
	var out []Model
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
		out = append(out, Model{ID: id, Label: label})
	}
	return out
}
