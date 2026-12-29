package direct

// Desktop-engine inference transport.
//
// Upstream rc.2045 accepts desktop inference only from its engine wire format:
//
//   - user-agent "opencode/latest/2.5.1/cli"
//   - x-freecode-resumable: 1 + x-freecode-inference-progress: 1
//   - a gzip-compressed JSON body carrying
//     {"freecode_attempt":{"id","protocol":2,"created_at_ms"}}
//   - matching x-freecode-resume-{id,protocol,created-at} headers
//
// The reply is an NDJSON progress envelope. Records are
// {"queued":true|false}, {"fallback":"..."}, or the terminal
// {"status":N,"headers":[[name,value],...]} followed by the real upstream
// response bytes (Anthropic JSON or text/event-stream).

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
)

const (
	inferenceProgressType = "application/vnd.freecode.inference-progress"
	engineUserAgent       = "opencode/latest/2.5.1/cli"
	maxProgressRecord     = 64 << 10
)

// encodeAttemptBody adds the freecode_attempt envelope and gzips it at the
// same compression level the desktop runtime uses (gzip level 1).
func encodeAttemptBody(body map[string]any, attemptID string, createdAtMS int64) ([]byte, error) {
	wrapped := make(map[string]any, len(body)+1)
	for k, v := range body {
		wrapped[k] = v
	}
	wrapped["freecode_attempt"] = map[string]any{
		"id":            attemptID,
		"protocol":      2,
		"created_at_ms": createdAtMS,
	}
	raw, err := json.Marshal(wrapped)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	zw, err := gzip.NewWriterLevel(&out, gzip.BestSpeed)
	if err != nil {
		return nil, err
	}
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

type progressRecord struct {
	Queued   *bool      `json:"queued"`
	Fallback string     `json:"fallback"`
	Status   *int       `json:"status"`
	Headers  [][]string `json:"headers"`
}

type progressBody struct {
	r *bufio.Reader
	c io.Closer
}

func (p *progressBody) Read(b []byte) (int, error) { return p.r.Read(b) }
func (p *progressBody) Close() error               { return p.c.Close() }

// decodeInferenceProgress consumes progress records until the terminal status
// record, then exposes the remaining bytes as the final response body.
func decodeInferenceProgress(resp *http.Response) (*http.Response, error) {
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return resp, nil
	}
	ct := strings.ToLower(resp.Header.Get("content-type"))
	if !strings.HasPrefix(strings.TrimSpace(ct), inferenceProgressType) {
		return resp, nil
	}
	orig := resp.Body
	br := bufio.NewReaderSize(orig, 32<<10)
	for {
		line, err := br.ReadBytes('\n')
		if err != nil {
			orig.Close()
			if errors.Is(err, io.EOF) {
				return nil, fmt.Errorf("推理进度流在最终响应前结束")
			}
			return nil, fmt.Errorf("读取推理进度流失败: %w", err)
		}
		if len(line) > maxProgressRecord {
			orig.Close()
			return nil, fmt.Errorf("推理进度记录超过 %d 字节", maxProgressRecord)
		}
		trimmed := bytes.TrimSpace(line)
		if len(trimmed) == 0 {
			continue
		}
		var rec progressRecord
		if err := json.Unmarshal(trimmed, &rec); err != nil {
			orig.Close()
			return nil, fmt.Errorf("解析推理进度记录失败: %w", err)
		}
		if rec.Queued != nil || rec.Fallback != "" {
			continue
		}
		if rec.Status == nil || *rec.Status < 200 || *rec.Status > 599 {
			orig.Close()
			return nil, fmt.Errorf("推理进度记录缺少合法 status: %s", truncate(string(trimmed), 200))
		}
		header := make(http.Header, len(rec.Headers))
		for _, kv := range rec.Headers {
			if len(kv) >= 2 && kv[0] != "" {
				header.Add(kv[0], kv[1])
			}
		}
		status := *rec.Status
		resp.StatusCode = status
		resp.Status = fmt.Sprintf("%d %s", status, http.StatusText(status))
		resp.Header = header
		resp.ContentLength = -1
		if status == http.StatusNoContent || status == http.StatusResetContent || status == http.StatusNotModified {
			// These statuses never carry a body.
			resp.Header.Del("content-type")
			orig.Close()
			resp.Body = io.NopCloser(bytes.NewReader(nil))
			return resp, nil
		}
		resp.Body = &progressBody{r: br, c: orig}
		return resp, nil
	}
}
