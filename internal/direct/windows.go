//go:build windows

package direct

import (
	"bytes"
	"context"
	"encoding/json"
	"os/exec"
	"regexp"
	"runtime"
	"syscall"
	"time"
	"unsafe"
)

var (
	modCrypt32               = syscall.NewLazyDLL("crypt32.dll")
	modKernel32              = syscall.NewLazyDLL("kernel32.dll")
	procCryptUnprotectData   = modCrypt32.NewProc("CryptUnprotectData")
	procLocalFree            = modKernel32.NewProc("LocalFree")
	procGlobalMemoryStatusEx = modKernel32.NewProc("GlobalMemoryStatusEx")
)

type dataBlob struct {
	cbData uint32
	pbData *byte
}

func makeBlob(b []byte) dataBlob {
	if len(b) == 0 {
		return dataBlob{}
	}
	return dataBlob{cbData: uint32(len(b)), pbData: &b[0]}
}

// dpapiUnprotect 调用 crypt32!CryptUnprotectData 解密当前 Windows 用户加密的数据。
func dpapiUnprotect(data []byte) ([]byte, error) {
	in := makeBlob(data)
	var out dataBlob
	r, _, err := procCryptUnprotectData.Call(
		uintptr(unsafe.Pointer(&in)),
		0,
		0,
		0,
		0,
		0,
		uintptr(unsafe.Pointer(&out)),
	)
	runtime.KeepAlive(data)
	if r == 0 {
		return nil, err
	}
	defer procLocalFree.Call(uintptr(unsafe.Pointer(out.pbData)))
	if out.pbData == nil || out.cbData == 0 {
		return nil, nil
	}
	result := make([]byte, out.cbData)
	copy(result, unsafe.Slice(out.pbData, out.cbData))
	return result, nil
}

type memoryStatusEx struct {
	Length               uint32
	MemoryLoad           uint32
	TotalPhys            uint64
	AvailPhys            uint64
	TotalPageFile        uint64
	AvailPageFile        uint64
	TotalVirtual         uint64
	AvailVirtual         uint64
	AvailExtendedVirtual uint64
}

// totalPhysicalMemory 通过 kernel32!GlobalMemoryStatusEx 读取物理内存总量。
func totalPhysicalMemory() uint64 {
	var ms memoryStatusEx
	ms.Length = uint32(unsafe.Sizeof(ms))
	r, _, _ := procGlobalMemoryStatusEx.Call(uintptr(unsafe.Pointer(&ms)))
	if r == 0 {
		return 0
	}
	return ms.TotalPhys
}

var machineGuidRe = regexp.MustCompile(`(?i)MachineGuid\s+REG_(?:SZ|EXPAND_SZ)\s+(\{?[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\}?)`)

// windowsMachineGuid 读取注册表里的 MachineGuid（与 Node 版一致）。
func windowsMachineGuid() string {
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "reg.exe", "query", `HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
	if err != nil {
		return ""
	}
	m := machineGuidRe.FindSubmatch(out)
	if m == nil {
		return ""
	}
	return string(m[1])
}

// windowsSystemInfo 用 PowerShell 读取主板/BIOS/CPU 信息，失败时返回空 map。
func windowsSystemInfo() map[string]any {
	script := `try{[Console]::OutputEncoding=[Text.Encoding]::UTF8}catch{};` +
		`$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue;` +
		`$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue;` +
		`$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue;` +
		`$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1;` +
		`[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores;TotalMemory=$c.TotalPhysicalMemory;OsVersion=[System.Environment]::OSVersion.Version.ToString(3)}|ConvertTo-Json -Compress`
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "powershell.exe", "-NoLogo", "-NoProfile", "-NonInteractive", "-Command", script)
	out, err := cmd.Output()
	if err != nil {
		return map[string]any{}
	}
	var parsed map[string]any
	if err := json.Unmarshal(bytes.TrimSpace(out), &parsed); err != nil {
		return map[string]any{}
	}
	return parsed
}
