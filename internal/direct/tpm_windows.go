//go:build windows

package direct

import (
	"context"
	"crypto/elliptic"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"
)

func tpmP256Curve() elliptic.Curve { return elliptic.P256() }

var (
	tbsOnce          sync.Once
	tbsDLL           *syscall.LazyDLL
	tbsContextCreate *syscall.LazyProc
	tbsContextClose  *syscall.LazyProc
	tbsSubmitCommand *syscall.LazyProc
)

func tbsLoad() error {
	tbsOnce.Do(func() {
		tbsDLL = syscall.NewLazyDLL("tbs.dll")
		tbsContextCreate = tbsDLL.NewProc("Tbsi_Context_Create")
		tbsContextClose = tbsDLL.NewProc("Tbsip_Context_Close")
		tbsSubmitCommand = tbsDLL.NewProc("Tbsip_Submit_Command")
	})
	if err := tbsDLL.Load(); err != nil {
		return fmt.Errorf("load tbs.dll: %w", err)
	}
	for _, p := range []*syscall.LazyProc{tbsContextCreate, tbsContextClose, tbsSubmitCommand} {
		if err := p.Find(); err != nil {
			return fmt.Errorf("resolve %s: %w", p.Name, err)
		}
	}
	return nil
}

// tbsContextParams2 mirrors TBS_CONTEXT_PARAMS2. Version 2 selects TPM 2.0;
// flag 4 asks TBS to retain resource management for the context.
type tbsContextParams2 struct {
	Version uint32
	Flags   uint32
}

type tbsTransport struct {
	ctx    uintptr
	mu     sync.Mutex
	closed bool
}

func openTPMTransport() (tpmTransport, error) {
	if err := tbsLoad(); err != nil {
		return nil, err
	}
	params := tbsContextParams2{Version: 2, Flags: 4}
	var ctx uintptr
	r1, _, _ := tbsContextCreate.Call(uintptr(unsafe.Pointer(&params)), uintptr(unsafe.Pointer(&ctx)))
	if r1 != 0 {
		return nil, fmt.Errorf("Tbsi_Context_Create failed: 0x%x", uint32(r1))
	}
	if ctx == 0 {
		return nil, fmt.Errorf("Tbsi_Context_Create returned an empty context")
	}
	return &tbsTransport{ctx: ctx}, nil
}

func (t *tbsTransport) submit(command []byte) ([]byte, error) {
	if len(command) < 10 || len(command) > tpmMaxCommand {
		return nil, &tpmStatusError{}
	}
	// Mirror the allow-list enforced by the desktop worker's TBS shim.
	cc := uint32(command[6])<<24 | uint32(command[7])<<16 | uint32(command[8])<<8 | uint32(command[9])
	switch cc {
	case tpmCCCreatePrimary, tpmCCActivateCredential, tpmCCNVRead, tpmCCPolicySecret,
		tpmCCFlushContext, tpmCCNVReadPublic, tpmCCReadPublic, tpmCCStartAuthSession:
	default:
		return nil, fmt.Errorf("TPM command 0x%x is not allowed", cc)
	}
	if command[0] != 0x80 || (command[1] != 0x01 && command[1] != 0x02) {
		return nil, &tpmStatusError{}
	}
	size := uint32(command[2])<<24 | uint32(command[3])<<16 | uint32(command[4])<<8 | uint32(command[5])
	if int(size) != len(command) {
		return nil, &tpmStatusError{}
	}

	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil, fmt.Errorf("TPM context is closed")
	}
	out := make([]byte, tpmMaxCommand)
	outLen := uint32(len(out))
	r1, _, _ := tbsSubmitCommand.Call(
		t.ctx,
		0,   // locality
		200, // priority
		uintptr(unsafe.Pointer(&command[0])),
		uintptr(len(command)),
		uintptr(unsafe.Pointer(&out[0])),
		uintptr(unsafe.Pointer(&outLen)),
	)
	if r1 != 0 {
		return nil, fmt.Errorf("Tbsip_Submit_Command failed: 0x%x", uint32(r1))
	}
	if outLen < 10 || outLen > tpmMaxCommand {
		return nil, &tpmStatusError{}
	}
	return out[:outLen], nil
}

func (t *tbsTransport) close() error {
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.closed {
		return nil
	}
	t.closed = true
	r1, _, _ := tbsContextClose.Call(t.ctx)
	t.ctx = 0
	if r1 != 0 {
		return fmt.Errorf("Tbsip_Context_Close failed: 0x%x", uint32(r1))
	}
	return nil
}

// runPowerShell runs a short script through Windows PowerShell and returns its
// stdout. PowerShell is used only to read public EK certificates / CA-store
// intermediates; all TPM commands go directly through TBS above.
func runPowerShell(script string, timeout time.Duration) (string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	ps := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	utf16le := utf16.Encode([]rune(script))
	raw := make([]byte, 0, len(utf16le)*2)
	for _, u := range utf16le {
		raw = append(raw, byte(u), byte(u>>8))
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(out), "\x00", ""), nil
}

func parsePowerShellBase64Lines(out string) [][]byte {
	var certs [][]byte
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 16 || len(line) > ((tpmMaxCertDER+2)/3)*4 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(raw) == 0 || len(raw) > tpmMaxCertDER {
			continue
		}
		certs = append(certs, raw)
	}
	return certs
}

func tpmPowerShellManufacturerCerts() ([][]byte, error) {
	const script = `$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
if(Get-Command Get-TpmEndorsementKeyInfo -ErrorAction SilentlyContinue) {
  $info=Get-TpmEndorsementKeyInfo -HashAlgorithm Sha256 -ErrorAction Stop
  foreach($cert in (@($info.ManufacturerCertificates) | Select-Object -First 4)) {
    if($cert -and $cert.RawData -and $cert.RawData.Length -le 3072) {
      [Console]::Out.WriteLine([Convert]::ToBase64String($cert.RawData))
    }
  }
}`
	out, err := runPowerShell(script, 12*time.Second)
	if err != nil {
		return nil, err
	}
	return parsePowerShellBase64Lines(out), nil
}

func tpmPowerShellCertificateChain(leafBase64 string) ([][]byte, error) {
	if len(leafBase64) > ((tpmMaxCertDER+2)/3)*4 {
		return nil, fmt.Errorf("leaf certificate too large")
	}
	if _, err := base64.StdEncoding.DecodeString(leafBase64); err != nil {
		return nil, err
	}
	const scriptPrefix = `$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$der=[Convert]::FromBase64String('`
	const scriptSuffix = `')
if($der.Length -gt 3072){exit}
$current=New-Object System.Security.Cryptography.X509Certificates.X509Certificate2 -ArgumentList (,$der)
for($i=0;$i -lt 3;$i++){
  $issuer=[Convert]::ToBase64String($current.IssuerName.RawData)
  if($issuer -eq [Convert]::ToBase64String($current.SubjectName.RawData)){break}
  $next=Get-ChildItem -Path Cert:\LocalMachine\CA,Cert:\CurrentUser\CA -ErrorAction SilentlyContinue | Where-Object {
    $_.RawData.Length -le 3072 -and [Convert]::ToBase64String($_.SubjectName.RawData) -eq $issuer
  } | Select-Object -First 1
  if(!$next){break}
  [Console]::Out.WriteLine([Convert]::ToBase64String($next.RawData))
  $current=$next
}`
	out, err := runPowerShell(scriptPrefix+leafBase64+scriptSuffix, 12*time.Second)
	if err != nil {
		return nil, err
	}
	return parsePowerShellBase64Lines(out), nil
}
