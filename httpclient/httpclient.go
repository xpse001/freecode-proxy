// Package httpclient 提供访问 freecode 本机中继的公共 HTTP 客户端：
// 统一传输配置（不走系统代理、关闭自动解压）与鉴权/会话请求头注入。
//
// 该包不依赖模块内的 internal 包，可被其他项目直接 import（freecode-proxy/httpclient）。
package httpclient

import (
	"context"
	"io"
	"net"
	"net/http"
	"time"
)

// Client 是访问 freecode 本机中继的公共 HTTP 客户端。
type Client struct {
	http *http.Client
}

// New 创建客户端：
//   - Proxy 为 nil：只连本机中继，不走系统代理；
//   - DisableCompression：关闭自动解压，避免缓冲 SSE 流；
//   - 只设拨号超时，不设总超时，流式响应可以一直持续。
func New() *Client {
	return &Client{http: &http.Client{
		Transport: &http.Transport{
			Proxy:              nil, // 只连本机中继，不走系统代理
			DisableCompression: true,
			DialContext: (&net.Dialer{
				Timeout:   10 * time.Second,
				KeepAlive: 30 * time.Second,
			}).DialContext,
		},
	}}
}

// NewRequest 构造发往中继的请求：自动注入 Authorization: Bearer <apiKey>；
// conversation 非空时注入 x-freecode-conversation。
func (c *Client) NewRequest(ctx context.Context, method, rawURL, apiKey, conversation string, body io.Reader) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, method, rawURL, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("authorization", "Bearer "+apiKey)
	if conversation != "" {
		req.Header.Set("x-freecode-conversation", conversation)
	}
	return req, nil
}

// Do 发送请求并返回响应。
func (c *Client) Do(req *http.Request) (*http.Response, error) {
	return c.http.Do(req)
}
