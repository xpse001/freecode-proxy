package proxy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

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

// maxErrorLogBytes 是非 2xx 响应体写入日志的最大字节数，超出部分不读入日志。
const maxErrorLogBytes = 4 << 10

// oneLine 把响应体整理成适合单行日志的文本：折叠空白并截断到 500 个字符。
func oneLine(b []byte) string {
	s := strings.Join(strings.Fields(string(b)), " ")
	if r := []rune(s); len(r) > 500 {
		s = string(r[:500]) + "…"
	}
	return s
}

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
