package tpm

import (
	"context"
	"errors"
)

// ErrUnavailable 表示当前环境没有可用的 TPM 传输（例如非 Windows，或 TBS 无法打开上下文）。
var ErrUnavailable = errors.New("TPM transport unavailable")

// Transport 是 TPM 2.0 命令传输层，对应官方 device-tpm.mjs 中的 transport。
type Transport interface {
	// Submit 向 TPM 提交一条完整的 TPM 2.0 命令并返回完整响应。
	Submit(ctx context.Context, command []byte) ([]byte, error)
	// Certificates 返回本机可用的厂商 EK 证书（标准 base64 编码的 DER）。
	// 仅在 TPM NV 索引读取失败时作为回退使用。
	Certificates(ctx context.Context) ([]string, error)
	// CertificateChain 通过本机受信任的 CA 存储解析证书链（标准 base64 编码的 DER）。
	CertificateChain(ctx context.Context, derBase64 string) ([]string, error)
	// Close 关闭传输层并释放资源。
	Close() error
}
