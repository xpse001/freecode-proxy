//go:build windows

package tpm

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"runtime"
	"sync"
	"syscall"
	"unsafe"
)

var (
	modTBS            = syscall.NewLazyDLL("tbs.dll")
	procContextCreate = modTBS.NewProc("Tbsi_Context_Create")
	procContextClose  = modTBS.NewProc("Tbsip_Context_Close")
	procSubmitCommand = modTBS.NewProc("Tbsip_Submit_Command")
)

// tbsParams2 对应 TBS_CONTEXT_PARAMS2：version=2，flags=0x4（includeTpm20）。
type tbsParams2 struct {
	version uint32
	flags   uint32
}

type tbsTransport struct {
	mu     sync.Mutex
	ctx    uintptr
	closed bool
}

// Open 直接调用 tbs.dll 创建 TPM 2.0 上下文（对应官方 PowerShell 中的 Tbsi_Context_Create）。
func Open(ctx context.Context) (Transport, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	params := tbsParams2{version: 2, flags: 4}
	var handle uintptr
	r1, _, _ := procContextCreate.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&handle)))
	runtime.KeepAlive(&params)
	if r1 != 0 || handle == 0 {
		return nil, fmt.Errorf("%w: Tbsi_Context_Create failed (0x%x)", ErrUnavailable, uint32(r1))
	}
	return &tbsTransport{ctx: handle}, nil
}

// validCommand 只放行设备证明需要的 TPM 2.0 命令，防止该传输被用作任意 TPM 命令通道。
func validCommand(b []byte) bool {
	if len(b) < 10 || len(b) > maxCommandSize {
		return false
	}
	if b[0] != 0x80 || (b[1] != 1 && b[1] != 2) {
		return false
	}
	if binary.BigEndian.Uint32(b[2:6]) != uint32(len(b)) {
		return false
	}
	switch binary.BigEndian.Uint32(b[6:10]) {
	case ccCreatePrimary, ccActivateCredential, ccNVRead, ccPolicySecret,
		ccFlushContext, ccNVReadPublic, ccReadPublic, ccStartAuthSession:
		return true
	default:
		return false
	}
}

// Submit 调用 Tbsip_Submit_Command 提交命令，对应官方 C# 封装。
func (t *tbsTransport) Submit(ctx context.Context, command []byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !validCommand(command) {
		return nil, errors.New("invalid TPM command")
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed || t.ctx == 0 {
		return nil, errors.New("TBS context closed")
	}
	response := make([]byte, maxCommandSize)
	responseSize := uint32(len(response))
	r1, _, _ := procSubmitCommand.Call(
		t.ctx,
		0,   // locality
		200, // TBS_COMMAND_PRIORITY_NORMAL
		uintptr(unsafe.Pointer(&command[0])),
		uintptr(len(command)),
		uintptr(unsafe.Pointer(&response[0])),
		uintptr(unsafe.Pointer(&responseSize)),
	)
	runtime.KeepAlive(command)
	runtime.KeepAlive(response)
	if r1 != 0 || responseSize < 10 || responseSize > maxCommandSize {
		return nil, fmt.Errorf("TBS rejected command (0x%x, response size %d)", uint32(r1), responseSize)
	}
	return response[:responseSize], nil
}

// Certificates 返回厂商 EK 证书：先查本机证书存储，找不到时回退到 Get-TpmEndorsementKeyInfo。
func (t *tbsTransport) Certificates(ctx context.Context) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	certs, err := localEKCertificates()
	if err == nil && len(certs) > 0 {
		return certs, nil
	}
	if psCerts, psErr := powershellEKCertificates(); psErr == nil && len(psCerts) > 0 {
		return psCerts, nil
	}
	return certs, err
}

// CertificateChain 在本机 CA 存储中按签发者名称查找上级证书；本地枚举失败时回退到 PowerShell。
func (t *tbsTransport) CertificateChain(ctx context.Context, derBase64 string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	certs, err := localCertificateChain(derBase64)
	if err != nil {
		if psCerts, psErr := powershellCertificateChain(derBase64); psErr == nil {
			return psCerts, nil
		}
		return nil, err
	}
	return certs, nil
}

// Close 调用 Tbsip_Context_Close 关闭 TBS 上下文。
func (t *tbsTransport) Close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	if t.ctx != 0 {
		_, _, _ = procContextClose.Call(t.ctx)
		t.ctx = 0
	}
	return nil
}
