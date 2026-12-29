//go:build !windows

package direct

import "errors"

func dpapiUnprotect([]byte) ([]byte, error) {
	return nil, errors.New("DPAPI 仅在 Windows 上可用")
}

func totalPhysicalMemory() uint64 { return 0 }

func windowsMachineGuid() string { return "" }

func windowsSystemInfo() map[string]any { return map[string]any{} }
