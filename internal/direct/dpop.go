package direct

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"
)

func b64url(b []byte) string {
	return base64.RawURLEncoding.EncodeToString(b)
}

func sha256b64url(s string) string {
	sum := sha256.Sum256([]byte(s))
	return b64url(sum[:])
}

// parseDpopKey 把凭据里的 JWK 解析成 ECDSA P-256 私钥。
func parseDpopKey(j DpopJWK) (*ecdsa.PrivateKey, error) {
	if err := validateDpopJWK(j); err != nil {
		return nil, err
	}
	xb, err := base64.RawURLEncoding.DecodeString(j.X)
	if err != nil {
		return nil, errors.New("invalid_dpop_private_key")
	}
	yb, err := base64.RawURLEncoding.DecodeString(j.Y)
	if err != nil {
		return nil, errors.New("invalid_dpop_private_key")
	}
	db, err := base64.RawURLEncoding.DecodeString(j.D)
	if err != nil {
		return nil, errors.New("invalid_dpop_private_key")
	}
	curve := elliptic.P256()
	x := new(big.Int).SetBytes(xb)
	y := new(big.Int).SetBytes(yb)
	d := new(big.Int).SetBytes(db)
	if !curve.IsOnCurve(x, y) || d.Sign() <= 0 {
		return nil, errors.New("invalid_dpop_private_key")
	}
	return &ecdsa.PrivateKey{PublicKey: ecdsa.PublicKey{Curve: curve, X: x, Y: y}, D: d}, nil
}

// normalizeHtu 按 RFC 9449 把 URL 归一化为 scheme://host/path（去掉查询串与片段）。
func normalizeHtu(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", errors.New("invalid_dpop_url")
	}
	if (u.Scheme != "https" && u.Scheme != "http") || u.User != nil || u.Fragment != "" {
		return "", errors.New("invalid_dpop_url")
	}
	return u.Scheme + "://" + u.Host + u.Path, nil
}

type dpopHeader struct {
	Typ string        `json:"typ"`
	Alg string        `json:"alg"`
	Jwk dpopPublicJWK `json:"jwk"`
}

type dpopPublicJWK struct {
	Kty string `json:"kty"`
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type dpopPayload struct {
	Htm string `json:"htm"`
	Htu string `json:"htu"`
	Iat int64  `json:"iat"`
	Jti string `json:"jti"`
	Ath string `json:"ath,omitempty"`
}

// createDpopProof 生成一张 ES256 的 DPoP proof JWT（签名为 JOSE 的 r||s 64 字节格式）。
func createDpopProof(key *ecdsa.PrivateKey, jwk DpopJWK, method, rawURL, accessToken string, now time.Time) (string, error) {
	htu, err := normalizeHtu(rawURL)
	if err != nil {
		return "", err
	}
	headerJSON, err := json.Marshal(dpopHeader{
		Typ: "dpop+jwt",
		Alg: "ES256",
		Jwk: dpopPublicJWK{Kty: jwk.Kty, Crv: jwk.Crv, X: jwk.X, Y: jwk.Y},
	})
	if err != nil {
		return "", err
	}
	payload := dpopPayload{
		Htm: strings.ToUpper(method),
		Htu: htu,
		Iat: now.Unix(),
		Jti: randomUUID(),
	}
	if accessToken != "" {
		payload.Ath = sha256b64url(accessToken)
	}
	payloadJSON, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	signingInput := b64url(headerJSON) + "." + b64url(payloadJSON)
	digest := sha256.Sum256([]byte(signingInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		return "", err
	}
	sig := make([]byte, 64)
	r.FillBytes(sig[:32])
	s.FillBytes(sig[32:])
	return signingInput + "." + b64url(sig), nil
}

// dpopClock 记录本机时间与服务端时间的偏差，避免本机时钟不准导致 DPoP 被拒。
type dpopClock struct {
	mu         sync.Mutex
	offset     time.Duration
	calibrated bool
}

func (c *dpopClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.calibrated {
		return time.Now()
	}
	return time.Now().Add(c.offset)
}

func (c *dpopClock) isCalibrated() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.calibrated
}

func (c *dpopClock) set(serverTime time.Time) {
	c.mu.Lock()
	c.offset = serverTime.Sub(time.Now())
	c.calibrated = true
	c.mu.Unlock()
}

// rememberServerTime 用响应头 x-freecode-server-time（13 位毫秒时间戳）校准时钟。
func (c *dpopClock) rememberServerTime(h http.Header) bool {
	ts := h.Get("x-freecode-server-time")
	if len(ts) != 13 {
		return false
	}
	for _, r := range ts {
		if r < '0' || r > '9' {
			return false
		}
	}
	ms, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return false
	}
	c.set(time.UnixMilli(ms))
	return true
}

// calibrateFromDate 用响应头 Date 粗略校准时钟。
func (c *dpopClock) calibrateFromDate(h http.Header) {
	t, err := http.ParseTime(h.Get("date"))
	if err != nil {
		return
	}
	c.set(t)
}
