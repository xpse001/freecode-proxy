// Package direct 实现脱离 freecode 桌面端的直连模式：
// 复用 freecode 的登录凭据（解密 session.json），自己完成 DPoP 签名、机器指纹与令牌刷新，
// 直接调用 https://api.freecode.sh 的推理接口。
package direct

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	// AuthOrigin 是 FreeCode 的认证服务地址。
	AuthOrigin = "https://auth.freecode.sh"
	// APIOrigin 是 FreeCode 的 API 服务地址。
	APIOrigin = "https://api.freecode.sh"
	// ClientID 是 OAuth 客户端 ID。
	ClientID = "freecode-cli"
	// ReleaseVersion 是客户端版本号，写入 user-agent 与 x-freecode-version。
	ReleaseVersion = "0.1.0-rc.2037"
)

// DpopJWK 是凭据里保存的 DPoP 私钥（ECDSA P-256 JWK）。
type DpopJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
	D   string `json:"d"`
}

// User 是凭据里缓存的账号信息（可选）。
type User struct {
	ID    string `json:"id,omitempty"`
	Name  string `json:"name,omitempty"`
	Email string `json:"email,omitempty"`
}

// Credential 是直连模式使用的登录凭据。
type Credential struct {
	Mode           string  `json:"-"` // "freecode"（复用 freecode session）或 "own"（独立凭据文件）
	RefreshToken   string  `json:"refreshToken"`
	DpopPrivateJwk DpopJWK `json:"dpopPrivateJwk"`
	User           *User   `json:"user,omitempty"`
}

// freecodeRoot 返回 freecode 桌面端的数据目录（与 runtime.mjs 一致）。
func freecodeRoot() string {
	if h := os.Getenv("FREECODE_HOME"); h != "" {
		return h
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".freecode", "native", "desktop")
}

// FreecodeSessionPath 返回 freecode 的凭据文件路径。
func FreecodeSessionPath() string {
	return filepath.Join(freecodeRoot(), "session.json")
}

func appDataDir() string {
	if v := os.Getenv("APPDATA"); v != "" {
		return v
	}
	home, _ := os.UserHomeDir()
	return filepath.Join(home, "AppData", "Roaming")
}

func localStatePath() string {
	return filepath.Join(appDataDir(), "freecode-desktop", "Local State")
}

// FreecodeInstallationPath 返回 freecode 的安装 ID 文件路径。
func FreecodeInstallationPath() string {
	return filepath.Join(appDataDir(), "freecode", "installation.json")
}

// OwnDir 返回直连模式自己的数据目录。
func OwnDir() string {
	home, _ := os.UserHomeDir()
	return filepath.Join(home, ".freecode-direct")
}

// OwnCredentialPath 返回独立凭据文件路径（与 Node 版 freecode-direct.mjs 兼容）。
func OwnCredentialPath() string {
	return filepath.Join(OwnDir(), "credentials.json")
}

// OwnInstallationPath 返回直连模式自己的安装 ID 文件路径。
func OwnInstallationPath() string {
	return filepath.Join(OwnDir(), "installation.json")
}

// loadOscryptKey 从 Electron 的 Local State 读取 os_crypt 密钥：
// base64 解码 → 去掉 "DPAPI" 前缀 → DPAPI 解密 → 32 字节 AES-256 密钥。
func loadOscryptKey() ([]byte, error) {
	raw, err := os.ReadFile(localStatePath())
	if err != nil {
		return nil, fmt.Errorf("读取 Local State 失败: %v", err)
	}
	var state struct {
		OsCrypt struct {
			EncryptedKey string `json:"encrypted_key"`
		} `json:"os_crypt"`
	}
	if err := json.Unmarshal(raw, &state); err != nil {
		return nil, fmt.Errorf("解析 Local State 失败: %v", err)
	}
	if state.OsCrypt.EncryptedKey == "" {
		return nil, errors.New("Local State 里没有 os_crypt.encrypted_key")
	}
	enc, err := base64.StdEncoding.DecodeString(state.OsCrypt.EncryptedKey)
	if err != nil {
		return nil, fmt.Errorf("os_crypt.encrypted_key 不是合法 base64: %v", err)
	}
	if len(enc) < 5 || string(enc[:5]) != "DPAPI" {
		return nil, errors.New("os_crypt.encrypted_key 不是 DPAPI 格式")
	}
	key, err := dpapiUnprotect(enc[5:])
	if err != nil {
		return nil, fmt.Errorf("DPAPI 解密 os_crypt 密钥失败: %v", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("DPAPI 解出的 AES 密钥长度不是 32（实际 %d）", len(key))
	}
	return key, nil
}

// decryptV10 解密 Chromium OSCrypt 的 v10 密文：v10(3) + nonce(12) + ciphertext + tag(16)。
func decryptV10(key []byte, token string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		return "", fmt.Errorf("protectedSessionToken 不是合法 base64: %v", err)
	}
	if len(raw) < 3+12+16 || string(raw[:3]) != "v10" {
		return "", errors.New("session.json 不是 v10 (OSCrypt) 格式")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	plain, err := gcm.Open(nil, raw[3:15], raw[15:], nil)
	if err != nil {
		return "", fmt.Errorf("AES-GCM 解密失败: %v", err)
	}
	return string(plain), nil
}

// encryptV10 用同样的 v10 格式重新加密凭据明文。
func encryptV10(key []byte, plain string) (string, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, 12)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, nonce, []byte(plain), nil)
	raw := make([]byte, 0, 3+12+len(sealed))
	raw = append(raw, 'v', '1', '0')
	raw = append(raw, nonce...)
	raw = append(raw, sealed...)
	return base64.StdEncoding.EncodeToString(raw), nil
}

func decodeCredentialPlain(plain string) (*Credential, error) {
	if !strings.HasPrefix(plain, "fcv3:") {
		return nil, errors.New("凭据明文前缀不是 fcv3:")
	}
	var c Credential
	if err := json.Unmarshal([]byte(plain[5:]), &c); err != nil {
		return nil, fmt.Errorf("解析凭据 JSON 失败: %v", err)
	}
	if c.RefreshToken == "" {
		return nil, errors.New("凭据里没有 refreshToken")
	}
	if err := validateDpopJWK(c.DpopPrivateJwk); err != nil {
		return nil, err
	}
	return &c, nil
}

func encodeCredentialPlain(c *Credential) (string, error) {
	payload := struct {
		RefreshToken   string  `json:"refreshToken"`
		DpopPrivateJwk DpopJWK `json:"dpopPrivateJwk"`
	}{c.RefreshToken, c.DpopPrivateJwk}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return "fcv3:" + string(b), nil
}

// LoadFreecodeCredential 解密 freecode 的 session.json 得到凭据。
func LoadFreecodeCredential() (*Credential, error) {
	raw, err := os.ReadFile(FreecodeSessionPath())
	if err != nil {
		return nil, fmt.Errorf("读取 freecode session 失败: %v", err)
	}
	var session struct {
		ProtectedSessionToken string `json:"protectedSessionToken"`
	}
	if err := json.Unmarshal(raw, &session); err != nil {
		return nil, fmt.Errorf("解析 session.json 失败: %v", err)
	}
	if session.ProtectedSessionToken == "" {
		return nil, errors.New("session.json 里没有 protectedSessionToken")
	}
	key, err := loadOscryptKey()
	if err != nil {
		return nil, err
	}
	plain, err := decryptV10(key, session.ProtectedSessionToken)
	if err != nil {
		return nil, err
	}
	c, err := decodeCredentialPlain(plain)
	if err != nil {
		return nil, err
	}
	c.Mode = "freecode"
	return c, nil
}

// LoadOwnCredential 读取独立凭据文件（~/.freecode-direct/credentials.json）。
func LoadOwnCredential() (*Credential, error) {
	raw, err := os.ReadFile(OwnCredentialPath())
	if err != nil {
		return nil, fmt.Errorf("读取自己的凭据失败: %v", err)
	}
	var c Credential
	if err := json.Unmarshal(raw, &c); err != nil {
		return nil, fmt.Errorf("解析凭据文件失败: %v", err)
	}
	if c.RefreshToken == "" {
		return nil, errors.New("凭据文件里没有 refreshToken")
	}
	if err := validateDpopJWK(c.DpopPrivateJwk); err != nil {
		return nil, err
	}
	c.Mode = "own"
	return &c, nil
}

// LoadCredential 加载凭据：默认复用 freecode 的 session.json，
// 读不到时回退到独立凭据文件；ownLogin 为 true 时只用独立凭据文件。
func LoadCredential(ownLogin bool) (*Credential, error) {
	if ownLogin {
		return LoadOwnCredential()
	}
	var sessionErr error
	if _, err := os.Stat(FreecodeSessionPath()); err == nil {
		c, err := LoadFreecodeCredential()
		if err == nil {
			return c, nil
		}
		sessionErr = err
	}
	if _, err := os.Stat(OwnCredentialPath()); err == nil {
		return LoadOwnCredential()
	}
	if sessionErr != nil {
		return nil, fmt.Errorf("解密 freecode session 失败: %v（也可使用 node freecode-direct.mjs login --own-login 生成独立凭据）", sessionErr)
	}
	return nil, errors.New("没有可用凭据：请先启动 freecode 登录，或使用 node freecode-direct.mjs login --own-login 生成独立凭据")
}

// SaveCredential 把凭据写回原处：freecode 模式重新加密写回 session.json，own 模式写独立凭据文件。
func SaveCredential(c *Credential) error {
	if c.Mode == "freecode" {
		return writeFreecodeSession(c)
	}
	return writeOwnCredential(c)
}

func writeFreecodeSession(c *Credential) error {
	file := FreecodeSessionPath()
	raw, err := os.ReadFile(file)
	if err != nil {
		return err
	}
	var current map[string]any
	if err := json.Unmarshal(raw, &current); err != nil {
		return err
	}
	key, err := loadOscryptKey()
	if err != nil {
		return err
	}
	plain, err := encodeCredentialPlain(c)
	if err != nil {
		return err
	}
	token, err := encryptV10(key, plain)
	if err != nil {
		return err
	}
	if _, ok := current["version"]; !ok {
		current["version"] = 3
	}
	if _, ok := current["protection"]; !ok {
		current["protection"] = "electron-safe-storage"
	}
	current["protectedSessionToken"] = token
	out, err := json.Marshal(current)
	if err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%s.tmp", file, randomHex(8))
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func writeOwnCredential(c *Credential) error {
	if err := os.MkdirAll(OwnDir(), 0o700); err != nil {
		return err
	}
	value := map[string]any{
		"refreshToken":   c.RefreshToken,
		"dpopPrivateJwk": c.DpopPrivateJwk,
		"savedAt":        time.Now().UTC().Format(time.RFC3339),
	}
	if c.User != nil {
		value["user"] = c.User
	}
	out, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return err
	}
	file := OwnCredentialPath()
	tmp := fmt.Sprintf("%s.%s.tmp", file, randomHex(8))
	if err := os.WriteFile(tmp, out, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, file); err != nil {
		os.Remove(tmp)
		return err
	}
	return nil
}

func validateDpopJWK(j DpopJWK) error {
	if j.Kty != "EC" || j.Crv != "P-256" {
		return errors.New("invalid_dpop_private_key")
	}
	for _, v := range []string{j.X, j.Y, j.D} {
		if len(v) < 40 || len(v) > 90 {
			return errors.New("invalid_dpop_private_key")
		}
		if _, err := base64.RawURLEncoding.DecodeString(v); err != nil {
			return errors.New("invalid_dpop_private_key")
		}
	}
	return nil
}

func randomHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func randomUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
