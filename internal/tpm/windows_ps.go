//go:build windows

package tpm

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
)

// 以下 PowerShell 调用只在纯 Go 的本地证书回退失败时使用，
// 仅读取公开的厂商 EK 证书 / 本机 CA 存储，不承载任何 TPM 命令。

func runCertPowerShell(script string, timeout time.Duration) ([]string, error) {
	root := os.Getenv("SystemRoot")
	if root == "" {
		root = `C:\Windows`
	}
	ps := filepath.Join(root, "System32", "WindowsPowerShell", "v1.0", "powershell.exe")
	encoded := base64.StdEncoding.EncodeToString(utf16LE(script))
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, ps, "-NoLogo", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	out, err := cmd.Output()
	if err != nil {
		return nil, err
	}
	var certs []string
	for _, line := range strings.Split(strings.ReplaceAll(string(out), "\x00", ""), "\n") {
		line = strings.TrimSpace(line)
		if len(line) < 16 || len(line) > ((maxCertSize+2)/3)*4 {
			continue
		}
		raw, err := base64.StdEncoding.DecodeString(line)
		if err != nil || len(raw) == 0 || len(raw) > maxCertSize || base64.StdEncoding.EncodeToString(raw) != line {
			continue
		}
		certs = append(certs, line)
	}
	return certs, nil
}

func utf16LE(s string) []byte {
	units := utf16.Encode([]rune(s))
	out := make([]byte, 0, len(units)*2)
	for _, u := range units {
		out = append(out, byte(u), byte(u>>8))
	}
	return out
}

// powershellEKCertificates 对应官方实现中的 Get-TpmEndorsementKeyInfo 回退。
func powershellEKCertificates() ([]string, error) {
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
	return runCertPowerShell(script, 12*time.Second)
}

// powershellCertificateChain 对应官方实现扫描 Cert:\LocalMachine\CA 与 Cert:\CurrentUser\CA 的回退。
func powershellCertificateChain(leafBase64 string) ([]string, error) {
	if _, err := decodeBase64Exact(leafBase64, maxCertSize); err != nil {
		return nil, fmt.Errorf("invalid certificate")
	}
	const prefix = `$ErrorActionPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
$WarningPreference='SilentlyContinue'
$der=[Convert]::FromBase64String('`
	const suffix = `')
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
	return runCertPowerShell(prefix+leafBase64+suffix, 12*time.Second)
}
