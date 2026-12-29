package direct

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
)

const (
	machineIdentityVersion = 1
	maxMacAddresses        = 8
)

// genericHardwareUUIDs 是虚拟机/主板常见的占位 UUID（去掉连字符、小写）。
var genericHardwareUUIDs = []string{
	"03000200040005000006000700080009",
	"00020003000400050006000700080009",
	"123456781234567890abcddeefaabbcc",
}

var (
	genericSignalRe = regexp.MustCompile(`(?i)^(unknown|none|null|default string|to be filled by o\.e\.m\.?|not specified|not applicable|n/a|system serial number|system product name|0+)$`)
	hex32Re         = regexp.MustCompile(`^[0-9a-f]{32}$`)
	macRe           = regexp.MustCompile(`^[0-9a-f]{2}(:[0-9a-f]{2}){5}$`)
	installationRe  = regexp.MustCompile(`^h1_[a-f0-9]{64}$`)
)

// stableJson 序列化为键按字典序排列的紧凑 JSON（与 Node 版 stableJson 等价）。
func stableJson(v any) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return ""
	}
	return strings.TrimRight(buf.String(), "\n")
}

func cleanSignal(value string) string {
	result := strings.Join(strings.Fields(value), " ")
	if result == "" {
		return ""
	}
	if genericSignalRe.MatchString(result) {
		return ""
	}
	return result
}

func hardwareUuid(value string) string {
	hexStr := strings.ToLower(strings.ReplaceAll(value, "-", ""))
	if hex32Re.MatchString(hexStr) {
		same := true
		for i := 2; i < 32; i += 2 {
			if hexStr[i:i+2] != hexStr[0:2] {
				same = false
				break
			}
		}
		if same {
			return ""
		}
	}
	for _, g := range genericHardwareUUIDs {
		if hexStr == g {
			return ""
		}
	}
	return value
}

func validMac(value string) bool {
	l := strings.ToLower(value)
	return l != "00:00:00:00:00:00" && macRe.MatchString(l)
}

func memoryBucket(bytes uint64) int {
	v := float64(bytes) / float64(uint64(1)<<30)
	if v < 1 {
		v = 1
	}
	return int(math.Max(1, math.Pow(2, math.Round(math.Log2(v)))))
}

func cpuManufacturer(model string) string {
	l := strings.ToLower(model)
	switch {
	case strings.Contains(l, "apple"):
		return "Apple Inc."
	case strings.Contains(l, "intel"):
		return "Intel"
	case strings.Contains(l, "amd"):
		return "AMD"
	}
	return ""
}

func nodePlatform() string {
	switch runtime.GOOS {
	case "windows":
		return "win32"
	case "darwin":
		return "darwin"
	default:
		return runtime.GOOS
	}
}

func nodeArch() string {
	switch runtime.GOARCH {
	case "amd64":
		return "x64"
	case "386":
		return "ia32"
	default:
		return runtime.GOARCH
	}
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func num(v any) int {
	switch n := v.(type) {
	case float64:
		if n >= 0 && n <= math.MaxInt32 && n == math.Trunc(n) {
			return int(n)
		}
	case int:
		return n
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return int(i)
		}
	}
	return 0
}

func num64(v any) uint64 {
	switch n := v.(type) {
	case float64:
		if n >= 0 {
			return uint64(n)
		}
	case int:
		if n >= 0 {
			return uint64(n)
		}
	case json.Number:
		if i, err := n.Int64(); err == nil && i >= 0 {
			return uint64(i)
		}
	}
	return 0
}

func macAddresses() []string {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []string{}
	}
	out := []string{}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		mac := strings.ToLower(iface.HardwareAddr.String())
		if validMac(mac) {
			out = append(out, mac)
		}
	}
	sort.Strings(out)
	return out
}

func interfaceCount() int {
	ifaces, err := net.Interfaces()
	if err != nil {
		return 0
	}
	return len(ifaces)
}

// hardwareSnapshot 采集机器硬件信息，字段与 Node 版 hardwareSnapshot 一一对应。
func hardwareSnapshot() map[string]any {
	platform := nodePlatform()
	arch := nodeArch()
	hostname, _ := os.Hostname()
	cpuCount := runtime.NumCPU()
	machineID := ""
	system := map[string]any{"manufacturer": "", "model": "", "serial": "", "uuid": ""}
	cpu := map[string]any{"manufacturer": "", "brand": "", "cores": 0, "physicalCores": 0}
	distro := runtime.GOOS
	memory := totalPhysicalMemory()
	if runtime.GOOS == "windows" {
		machineID = windowsMachineGuid()
		info := windowsSystemInfo()
		system = map[string]any{
			"manufacturer": str(info["Manufacturer"]),
			"model":        str(info["Model"]),
			"serial":       str(info["Serial"]),
			"uuid":         str(info["Uuid"]),
		}
		cpu = map[string]any{
			"manufacturer":  str(info["CpuManufacturer"]),
			"brand":         str(info["CpuBrand"]),
			"cores":         num(info["Cores"]),
			"physicalCores": num(info["PhysicalCores"]),
		}
		distro = "Windows"
		if v := str(info["OsVersion"]); v != "" {
			distro = "Windows " + v
		}
		if memory == 0 {
			memory = num64(info["TotalMemory"])
		}
	}
	manufacturer := str(cpu["manufacturer"])
	brand := str(cpu["brand"])
	if manufacturer == "" {
		manufacturer = cpuManufacturer(brand)
	}
	cores := num(cpu["cores"])
	if cores == 0 {
		cores = cpuCount
	}
	physicalCores := num(cpu["physicalCores"])
	if physicalCores == 0 {
		physicalCores = cpuCount
	}
	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = os.Getenv("ComSpec")
	}
	shellName := ""
	if shell != "" {
		shellName = filepath.Base(shell)
	}
	return map[string]any{
		"machineId": machineID,
		"system":    system,
		"cpu": map[string]any{
			"manufacturer":  manufacturer,
			"brand":         brand,
			"cores":         cores,
			"physicalCores": physicalCores,
		},
		"os": map[string]any{
			"platform": platform,
			"distro":   distro,
			"arch":     arch,
			"hostname": hostname,
		},
		"runtime": map[string]any{
			"nodeVersion":     runtime.Version(),
			"platform":        platform,
			"arch":            arch,
			"shell":           shellName,
			"cpuCount":        cpuCount,
			"memoryBucketGiB": memoryBucket(memory),
		},
		"network": map[string]any{
			"macAddresses":   macAddresses(),
			"interfaceCount": interfaceCount(),
		},
	}
}

func stringList(v any) []string {
	var raw []string
	switch list := v.(type) {
	case []string:
		raw = list
	case []any:
		for _, item := range list {
			if s, ok := item.(string); ok {
				raw = append(raw, s)
			}
		}
	}
	seen := map[string]bool{}
	out := []string{}
	for _, s := range raw {
		c := cleanSignal(s)
		if c == "" || seen[c] {
			continue
		}
		seen[c] = true
		out = append(out, c)
	}
	sort.Strings(out)
	return out
}

// normalizeSnapshot 清洗硬件快照里的占位值，得到参与指纹计算的规范结构。
func normalizeSnapshot(input map[string]any) map[string]any {
	text := func(v any) string { return cleanSignal(str(v)) }
	sub := func(key string) map[string]any {
		m, _ := input[key].(map[string]any)
		if m == nil {
			m = map[string]any{}
		}
		return m
	}
	system := sub("system")
	cpu := sub("cpu")
	osInfo := sub("os")
	rt := sub("runtime")
	network := sub("network")
	return map[string]any{
		"machineId": text(input["machineId"]),
		"system": map[string]any{
			"manufacturer": text(system["manufacturer"]),
			"model":        text(system["model"]),
			"serial":       text(system["serial"]),
			"uuid":         hardwareUuid(text(system["uuid"])),
		},
		"cpu": map[string]any{
			"manufacturer":  text(cpu["manufacturer"]),
			"brand":         text(cpu["brand"]),
			"cores":         num(cpu["cores"]),
			"physicalCores": num(cpu["physicalCores"]),
		},
		"os": map[string]any{
			"platform": text(osInfo["platform"]),
			"distro":   text(osInfo["distro"]),
			"arch":     text(osInfo["arch"]),
			"hostname": text(osInfo["hostname"]),
		},
		"runtime": map[string]any{
			"nodeVersion":     text(rt["nodeVersion"]),
			"platform":        text(rt["platform"]),
			"arch":            text(rt["arch"]),
			"shell":           text(rt["shell"]),
			"cpuCount":        num(rt["cpuCount"]),
			"memoryBucketGiB": num(rt["memoryBucketGiB"]),
		},
		"network": map[string]any{
			"macAddresses":   stringList(network["macAddresses"]),
			"interfaceCount": num(network["interfaceCount"]),
		},
	}
}

func componentHash(typ, value string) string {
	if value == "" || value == "{}" {
		return ""
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("freecode:machine-component:v%d:%s\x00%s", machineIdentityVersion, typ, value)))
	return b64url(sum[:])
}

// calculateMachineIdentity 由规范快照计算机器指纹与各组件哈希（与 Node 版算法一致）。
func calculateMachineIdentity(snapshot map[string]any) map[string]any {
	system := snapshot["system"].(map[string]any)
	osInfo := snapshot["os"].(map[string]any)
	rt := snapshot["runtime"].(map[string]any)
	network := snapshot["network"].(map[string]any)
	machineID := str(snapshot["machineId"])
	uuid := str(system["uuid"])
	quality := "weak"
	if machineID != "" || uuid != "" {
		quality = "strong"
	} else if len(stringList(network["macAddresses"])) > 0 {
		quality = "medium"
	}
	shape := map[string]any{
		"manufacturer":    str(system["manufacturer"]),
		"model":           str(system["model"]),
		"cpu":             snapshot["cpu"],
		"platform":        str(osInfo["platform"]),
		"distro":          str(osInfo["distro"]),
		"arch":            str(osInfo["arch"]),
		"memoryBucketGiB": num(rt["memoryBucketGiB"]),
	}
	components := map[string]any{}
	add := func(key, value string) {
		if value != "" {
			components[key] = value
		}
	}
	add("os_machine", componentHash("os_machine", machineID))
	add("hardware_uuid", componentHash("hardware_uuid", uuid))
	add("hardware_serial", componentHash("hardware_serial", str(system["serial"])))
	add("hostname", componentHash("hostname", str(osInfo["hostname"])))
	add("system_shape", componentHash("system_shape", stableJson(shape)))
	macs := stringList(network["macAddresses"])
	if len(macs) > maxMacAddresses {
		macs = macs[:maxMacAddresses]
	}
	macHashes := []string{}
	for _, m := range macs {
		if h := componentHash("mac", m); h != "" {
			macHashes = append(macHashes, h)
		}
	}
	if len(macHashes) > 0 {
		components["mac"] = macHashes
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("freecode:machine-fingerprint:v%d\x00%s", machineIdentityVersion, stableJson(snapshot))))
	return map[string]any{
		"version":     machineIdentityVersion,
		"fingerprint": b64url(sum[:]),
		"quality":     quality,
		"components":  components,
	}
}

// encodeMachineIdentity 把机器身份编码为 x-freecode-machine-identity 头的值。
func encodeMachineIdentity(identity map[string]any) (string, error) {
	payload := map[string]any{
		"v": identity["version"],
		"f": identity["fingerprint"],
		"q": identity["quality"],
		"c": identity["components"],
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

// installationId 读取 freecode 的安装 ID，读不到时生成一个并保存到自己的目录。
func installationId() string {
	for _, file := range []string{FreecodeInstallationPath(), OwnInstallationPath()} {
		raw, err := os.ReadFile(file)
		if err != nil {
			continue
		}
		var value struct {
			Version        int    `json:"version"`
			InstallationID string `json:"installationId"`
		}
		if json.Unmarshal(raw, &value) == nil && value.Version == 1 && installationRe.MatchString(value.InstallationID) {
			return value.InstallationID
		}
	}
	sum := sha256.Sum256([]byte(randomUUID()))
	id := "h1_" + hex.EncodeToString(sum[:])
	if err := os.MkdirAll(OwnDir(), 0o700); err == nil {
		_ = os.WriteFile(OwnInstallationPath(), []byte(fmt.Sprintf(`{"version":1,"installationId":"%s"}`, id)), 0o600)
	}
	return id
}
