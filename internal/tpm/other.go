//go:build !windows

package tpm

import "context"

// Open 在非 Windows 平台不可用；官方实现的其他平台传输不在此范围内。
func Open(context.Context) (Transport, error) {
	return nil, ErrUnavailable
}
