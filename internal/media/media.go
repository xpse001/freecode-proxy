// Package media 负责把请求体里的 base64 图片上传到 freecode 中继并改写为 url 引用。
package media

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"time"

	"freecode-proxy/httpclient"
	"freecode-proxy/internal/config"
)

// maxImageBytes 是单张 base64 图片解码后的上限 8MB，超出则保留原样。
const maxImageBytes = 8 << 20

// Uploader 是图片上传能力的抽象：中继模式与直连模式各自实现。
type Uploader interface {
	UploadMedia(ctx context.Context, conversation, mime string, payload []byte) (string, error)
}

// RelayUploader 通过 freecode 本机中继的 /model-media 上传图片。
type RelayUploader struct {
	Client *httpclient.Client
	Relay  *config.Relay
}

// UploadMedia 实现 Uploader：先 HEAD 查重，404 时再 PUT 上传。
func (u *RelayUploader) UploadMedia(ctx context.Context, conversation, mime string, payload []byte) (string, error) {
	return uploadMedia(ctx, u.Client, u.Relay, conversation, mime, payload)
}

// RewriteImages 把 base64 图片上传到上游，成功后替换为 url 形式。
//
// 只处理 messages[].content[] 里 type=image 且 source.type=base64 的块；
// mime 仅限 png/jpeg/webp/gif，解码后 1 字节到 8MB 之间。
// 任何一步失败都保留原始 base64 继续转发，不影响请求本身。
func RewriteImages(ctx context.Context, uploader Uploader, conversation string, body map[string]any) {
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
			mediaURL, err := uploader.UploadMedia(ctx, conversation, mime, bytesVal)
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
func uploadMedia(ctx context.Context, client *httpclient.Client, relay *config.Relay, conversation, mime string, payload []byte) (string, error) {
	sum := sha256.Sum256(payload)
	u := relay.Origin + "/model-media?sha256=" + hex.EncodeToString(sum[:])

	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()

	// 第一步：HEAD 查重，中继已有这张图时直接复用。
	head, err := client.NewRequest(cctx, http.MethodHead, u, relay.APIKey, conversation, nil)
	if err != nil {
		return "", err
	}
	resp, err := client.Do(head)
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
	put, err := client.NewRequest(cctx, http.MethodPut, u, relay.APIKey, conversation, bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	put.Header.Set("content-type", mime)
	presp, err := client.Do(put)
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
