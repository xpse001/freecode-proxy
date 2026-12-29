package direct

import (
	"compress/gzip"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

// testJWK 生成一把测试用的 P-256 私钥及其 JWK。
func testJWK(t *testing.T) (DpopJWK, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	size := (key.Curve.Params().BitSize + 7) / 8
	x := make([]byte, size)
	key.X.FillBytes(x)
	y := make([]byte, size)
	key.Y.FillBytes(y)
	d := make([]byte, size)
	key.D.FillBytes(d)
	return DpopJWK{Kty: "EC", Crv: "P-256", X: b64url(x), Y: b64url(y), D: b64url(d)}, key
}

// checkDpopProof 校验 DPoP proof 的结构、声明与 ES256 签名。
func checkDpopProof(proof, wantHtu, wantHtm, wantAth string, pub *ecdsa.PublicKey) error {
	parts := strings.Split(proof, ".")
	if len(parts) != 3 {
		return fmt.Errorf("proof has %d parts, want 3", len(parts))
	}
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return fmt.Errorf("decode header: %v", err)
	}
	var header struct {
		Typ string            `json:"typ"`
		Alg string            `json:"alg"`
		Jwk map[string]string `json:"jwk"`
	}
	if err := json.Unmarshal(headerJSON, &header); err != nil {
		return fmt.Errorf("parse header: %v", err)
	}
	if header.Typ != "dpop+jwt" || header.Alg != "ES256" {
		return fmt.Errorf("header = %+v", header)
	}
	if _, ok := header.Jwk["d"]; ok {
		return errors.New("jwk must not contain the private key")
	}
	if header.Jwk["kty"] != "EC" || header.Jwk["crv"] != "P-256" || header.Jwk["x"] == "" || header.Jwk["y"] == "" {
		return fmt.Errorf("jwk = %+v", header.Jwk)
	}
	payloadJSON, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return fmt.Errorf("decode payload: %v", err)
	}
	var payload struct {
		Htm string `json:"htm"`
		Htu string `json:"htu"`
		Iat int64  `json:"iat"`
		Jti string `json:"jti"`
		Ath string `json:"ath"`
	}
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		return fmt.Errorf("parse payload: %v", err)
	}
	if payload.Htm != wantHtm {
		return fmt.Errorf("htm = %q, want %q", payload.Htm, wantHtm)
	}
	if payload.Htu != wantHtu {
		return fmt.Errorf("htu = %q, want %q", payload.Htu, wantHtu)
	}
	if payload.Jti == "" || payload.Iat == 0 {
		return fmt.Errorf("jti=%q iat=%d", payload.Jti, payload.Iat)
	}
	if payload.Ath != wantAth {
		return fmt.Errorf("ath = %q, want %q", payload.Ath, wantAth)
	}
	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || len(sig) != 64 {
		return fmt.Errorf("signature = %d bytes, err=%v", len(sig), err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	r := new(big.Int).SetBytes(sig[:32])
	s := new(big.Int).SetBytes(sig[32:])
	if !ecdsa.Verify(pub, digest[:], r, s) {
		return errors.New("signature does not verify")
	}
	return nil
}

func verifyDpopProof(t *testing.T, proof, wantHtu, wantHtm, wantAth string, pub *ecdsa.PublicKey) {
	t.Helper()
	if err := checkDpopProof(proof, wantHtu, wantHtm, wantAth, pub); err != nil {
		t.Fatal(err)
	}
}

func TestCreateDpopProof(t *testing.T) {
	jwk, key := testJWK(t)
	now := time.Unix(1700000000, 0)
	proof, err := createDpopProof(key, jwk, "post", "https://api.freecode.sh/api/workspace/inference/v1/messages?x=1", "access-token", now)
	if err != nil {
		t.Fatal(err)
	}
	verifyDpopProof(t, proof, "https://api.freecode.sh/api/workspace/inference/v1/messages", "POST", sha256b64url("access-token"), &key.PublicKey)

	parts := strings.Split(proof, ".")
	payloadJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var payload map[string]any
	if err := json.Unmarshal(payloadJSON, &payload); err != nil {
		t.Fatal(err)
	}
	if payload["iat"] != float64(now.Unix()) {
		t.Errorf("iat = %v, want %d", payload["iat"], now.Unix())
	}

	// 不带 access token 时不应出现 ath。
	proof, err = createDpopProof(key, jwk, "POST", "https://auth.freecode.sh/api/auth/oauth2/token", "", now)
	if err != nil {
		t.Fatal(err)
	}
	verifyDpopProof(t, proof, "https://auth.freecode.sh/api/auth/oauth2/token", "POST", "", &key.PublicKey)
}

func TestNormalizeHtu(t *testing.T) {
	cases := []struct {
		in      string
		want    string
		wantErr bool
	}{
		{"https://api.freecode.sh/a/b?x=1", "https://api.freecode.sh/a/b", false},
		{"http://127.0.0.1:8787/v1/messages", "http://127.0.0.1:8787/v1/messages", false},
		{"https://api.freecode.sh/a#frag", "", true},
		{"https://user:pass@api.freecode.sh/a", "", true},
		{"ftp://api.freecode.sh/a", "", true},
	}
	for _, tc := range cases {
		got, err := normalizeHtu(tc.in)
		if tc.wantErr {
			if err == nil {
				t.Errorf("normalizeHtu(%q) expected error, got %q", tc.in, got)
			}
			continue
		}
		if err != nil || got != tc.want {
			t.Errorf("normalizeHtu(%q) = %q, %v; want %q", tc.in, got, err, tc.want)
		}
	}
}

func TestDpopClock(t *testing.T) {
	var clock dpopClock
	if clock.isCalibrated() {
		t.Fatal("new clock should not be calibrated")
	}
	h := http.Header{}
	h.Set("x-freecode-server-time", "1700000000000")
	if !clock.rememberServerTime(h) {
		t.Fatal("rememberServerTime returned false")
	}
	if !clock.isCalibrated() {
		t.Fatal("clock should be calibrated")
	}
	if diff := clock.now().Sub(time.UnixMilli(1700000000000)); diff > 2*time.Second || diff < -2*time.Second {
		t.Fatalf("clock.now() off by %v", diff)
	}

	bad := http.Header{}
	bad.Set("x-freecode-server-time", "not-a-timestamp")
	if clock.rememberServerTime(bad) {
		t.Fatal("invalid server time header should be rejected")
	}

	var dateClock dpopClock
	want := time.Now().UTC().Add(-5 * time.Second).Truncate(time.Second)
	dh := http.Header{}
	dh.Set("date", want.Format(http.TimeFormat))
	dateClock.calibrateFromDate(dh)
	if !dateClock.isCalibrated() {
		t.Fatal("clock should be calibrated from Date header")
	}
	if diff := dateClock.now().Sub(want); diff > 2*time.Second || diff < -2*time.Second {
		t.Fatalf("date-calibrated clock off by %v", diff)
	}
}

func TestCredentialEncryptRoundTrip(t *testing.T) {
	key := make([]byte, 32)
	if _, err := rand.Read(key); err != nil {
		t.Fatal(err)
	}
	jwk, _ := testJWK(t)
	cred := &Credential{Mode: "freecode", RefreshToken: "rt_secret_value", DpopPrivateJwk: jwk}
	plain, err := encodeCredentialPlain(cred)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(plain, "fcv3:") {
		t.Fatalf("plain = %q", plain)
	}
	token, err := encryptV10(key, plain)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(token)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw[:3]) != "v10" {
		t.Fatalf("ciphertext prefix = %q", raw[:3])
	}
	got, err := decryptV10(key, token)
	if err != nil {
		t.Fatal(err)
	}
	if got != plain {
		t.Fatal("decrypted plaintext differs")
	}
	decoded, err := decodeCredentialPlain(got)
	if err != nil {
		t.Fatal(err)
	}
	if decoded.RefreshToken != cred.RefreshToken || decoded.DpopPrivateJwk != cred.DpopPrivateJwk {
		t.Fatalf("decoded credential = %+v", decoded)
	}

	wrongKey := make([]byte, 32)
	if _, err := decryptV10(wrongKey, token); err == nil {
		t.Fatal("decrypt with wrong key should fail")
	}
	if _, err := decodeCredentialPlain("fcv2:{}"); err == nil {
		t.Fatal("decodeCredentialPlain should reject non-fcv3 prefix")
	}
	if err := validateDpopJWK(DpopJWK{Kty: "RSA", Crv: "P-256", X: jwk.X, Y: jwk.Y, D: jwk.D}); err == nil {
		t.Fatal("validateDpopJWK should reject RSA keys")
	}
	if err := validateDpopJWK(DpopJWK{Kty: "EC", Crv: "P-256", X: "short", Y: jwk.Y, D: jwk.D}); err == nil {
		t.Fatal("validateDpopJWK should reject short coordinates")
	}
}

func TestNormalizeSnapshotAndIdentity(t *testing.T) {
	raw := map[string]any{
		"machineId": "  {11111111-2222-3333-4444-555555555555} ",
		"system": map[string]any{
			"manufacturer": "Dell Inc.",
			"model":        "OptiPlex 7090",
			"serial":       "To be filled by O.E.M.",
			"uuid":         "4c4c4544-0042-3510-8051-b4c04f4e3732",
		},
		"cpu": map[string]any{
			"manufacturer":  "Intel",
			"brand":         "Intel(R) Core(TM) i7-11700",
			"cores":         float64(16),
			"physicalCores": float64(8),
		},
		"os": map[string]any{
			"platform": "win32",
			"distro":   "Windows 10.0.19045",
			"arch":     "x64",
			"hostname": "DESKTOP-TEST",
		},
		"runtime": map[string]any{
			"nodeVersion":     "go1.27.5",
			"platform":        "win32",
			"arch":            "x64",
			"shell":           "cmd.exe",
			"cpuCount":        float64(16),
			"memoryBucketGiB": float64(16),
		},
		"network": map[string]any{
			"macAddresses":   []string{"aa:bb:cc:dd:ee:ff", "aa:bb:cc:dd:ee:ff", "00:00:00:00:00:00"},
			"interfaceCount": float64(3),
		},
	}
	snapshot := normalizeSnapshot(raw)
	if snapshot["machineId"] != "{11111111-2222-3333-4444-555555555555}" {
		t.Errorf("machineId = %q", snapshot["machineId"])
	}
	system := snapshot["system"].(map[string]any)
	if system["serial"] != "" {
		t.Errorf("placeholder serial should be cleaned, got %q", system["serial"])
	}
	if system["uuid"] != "4c4c4544-0042-3510-8051-b4c04f4e3732" {
		t.Errorf("uuid = %q", system["uuid"])
	}
	network := snapshot["network"].(map[string]any)
	macs := network["macAddresses"].([]string)
	if len(macs) != 2 || macs[0] != "00:00:00:00:00:00" || macs[1] != "aa:bb:cc:dd:ee:ff" {
		t.Errorf("macAddresses = %v", macs)
	}

	// 规范化后的快照应序列化为键按字典序排列的紧凑 JSON。
	const canonical = `{"cpu":{"brand":"Intel(R) Core(TM) i7-11700","cores":16,"manufacturer":"Intel","physicalCores":8},"machineId":"{11111111-2222-3333-4444-555555555555}","network":{"interfaceCount":3,"macAddresses":["00:00:00:00:00:00","aa:bb:cc:dd:ee:ff"]},"os":{"arch":"x64","distro":"Windows 10.0.19045","hostname":"DESKTOP-TEST","platform":"win32"},"runtime":{"arch":"x64","cpuCount":16,"memoryBucketGiB":16,"nodeVersion":"go1.27.5","platform":"win32","shell":"cmd.exe"},"system":{"manufacturer":"Dell Inc.","model":"OptiPlex 7090","serial":"","uuid":"4c4c4544-0042-3510-8051-b4c04f4e3732"}}`
	if got := stableJson(snapshot); got != canonical {
		t.Fatalf("stableJson(snapshot) =\n%s\nwant\n%s", got, canonical)
	}

	identity := calculateMachineIdentity(snapshot)
	if identity["quality"] != "strong" {
		t.Errorf("quality = %v, want strong", identity["quality"])
	}
	fpSum := sha256.Sum256([]byte("freecode:machine-fingerprint:v1\x00" + canonical))
	if identity["fingerprint"] != b64url(fpSum[:]) {
		t.Errorf("fingerprint = %v, want %s", identity["fingerprint"], b64url(fpSum[:]))
	}
	components := identity["components"].(map[string]any)
	for _, key := range []string{"os_machine", "hardware_uuid", "hostname", "system_shape", "mac"} {
		if _, ok := components[key]; !ok {
			t.Errorf("components missing %q: %v", key, components)
		}
	}
	if _, ok := components["hardware_serial"]; ok {
		t.Errorf("components should not include hardware_serial: %v", components)
	}
	hostSum := sha256.Sum256([]byte("freecode:machine-component:v1:hostname\x00DESKTOP-TEST"))
	if components["hostname"] != b64url(hostSum[:]) {
		t.Errorf("hostname component = %v, want %s", components["hostname"], b64url(hostSum[:]))
	}

	encoded, err := encodeMachineIdentity(identity)
	if err != nil {
		t.Fatal(err)
	}
	decodedJSON, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	var payload map[string]any
	if err := json.Unmarshal(decodedJSON, &payload); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"v", "f", "q", "c"} {
		if _, ok := payload[key]; !ok {
			t.Errorf("encoded identity missing %q: %s", key, decodedJSON)
		}
	}

	// 换主机名后指纹必须变化。
	raw["os"].(map[string]any)["hostname"] = "DESKTOP-OTHER"
	other := calculateMachineIdentity(normalizeSnapshot(raw))
	if other["fingerprint"] == identity["fingerprint"] {
		t.Error("fingerprint should change when hostname changes")
	}

	// 只有 MAC 时质量为 medium，什么都没有时为 weak。
	medium := calculateMachineIdentity(normalizeSnapshot(map[string]any{
		"network": map[string]any{"macAddresses": []string{"aa:bb:cc:dd:ee:ff"}},
	}))
	if medium["quality"] != "medium" {
		t.Errorf("quality = %v, want medium", medium["quality"])
	}
	weak := calculateMachineIdentity(normalizeSnapshot(map[string]any{}))
	if weak["quality"] != "weak" {
		t.Errorf("quality = %v, want weak", weak["quality"])
	}
}

func TestHardwareUuidAndCleanSignal(t *testing.T) {
	if got := hardwareUuid("03000200-0400-0500-0006-000700080009"); got != "" {
		t.Errorf("generic UUID should be cleared, got %q", got)
	}
	if got := hardwareUuid("11111111-1111-1111-1111-111111111111"); got != "" {
		t.Errorf("repeated-byte UUID should be cleared, got %q", got)
	}
	if got := hardwareUuid("4c4c4544-0042-3510-8051-b4c04f4e3732"); got != "4c4c4544-0042-3510-8051-b4c04f4e3732" {
		t.Errorf("real UUID changed: %q", got)
	}
	for _, v := range []string{"unknown", "None", "Default string", "To be filled by O.E.M.", "0000", "N/A"} {
		if got := cleanSignal(v); got != "" {
			t.Errorf("cleanSignal(%q) = %q, want empty", v, got)
		}
	}
	if got := cleanSignal("  Dell   Inc. "); got != "Dell Inc." {
		t.Errorf("cleanSignal = %q", got)
	}
	if got := memoryBucket(16 << 30); got != 16 {
		t.Errorf("memoryBucket(16GiB) = %d", got)
	}
	if got := memoryBucket(15 << 30); got != 16 {
		t.Errorf("memoryBucket(15GiB) = %d", got)
	}
	if got := cpuManufacturer("AMD Ryzen 9"); got != "AMD" {
		t.Errorf("cpuManufacturer = %q", got)
	}
}

func TestInstallationId(t *testing.T) {
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	appData := filepath.Join(home, "AppData", "Roaming")
	t.Setenv("APPDATA", appData)

	want := "h1_" + strings.Repeat("ab", 32)
	if err := os.MkdirAll(filepath.Join(appData, "freecode"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(FreecodeInstallationPath(), []byte(fmt.Sprintf(`{"version":1,"installationId":"%s"}`, want)), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := installationId(); got != want {
		t.Fatalf("installationId() = %q, want %q", got, want)
	}

	// 删掉 freecode 的安装 ID 后应生成一个新的并保存到自己的目录。
	if err := os.Remove(FreecodeInstallationPath()); err != nil {
		t.Fatal(err)
	}
	generated := installationId()
	if !installationRe.MatchString(generated) {
		t.Fatalf("generated installation id = %q", generated)
	}
	raw, err := os.ReadFile(OwnInstallationPath())
	if err != nil {
		t.Fatal(err)
	}
	var saved struct {
		Version        int    `json:"version"`
		InstallationID string `json:"installationId"`
	}
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.Version != 1 || saved.InstallationID != generated {
		t.Fatalf("saved installation = %+v", saved)
	}
}

// setupOwnCredential 在临时 HOME 下写入独立凭据文件，返回凭据里的 JWK 与公钥。
func setupOwnCredential(t *testing.T) (DpopJWK, *ecdsa.PublicKey) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("USERPROFILE", home)
	t.Setenv("HOME", home)
	jwk, key := testJWK(t)
	cred := &Credential{Mode: "own", RefreshToken: "rt_initial", DpopPrivateJwk: jwk}
	if err := SaveCredential(cred); err != nil {
		t.Fatal(err)
	}
	return jwk, &key.PublicKey
}

func TestClientMessagesRefreshAndRetry(t *testing.T) {
	_, pub := setupOwnCredential(t)

	var mu sync.Mutex
	tokenCalls := 0
	seenRefreshTokens := []string{}
	var authSrv *httptest.Server
	authSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if req.URL.Path == serverTimePath && req.Method == http.MethodHead {
			w.Header().Set("x-freecode-server-time", fmt.Sprintf("%d", time.Now().UnixMilli()))
			w.WriteHeader(http.StatusOK)
			return
		}
		if req.URL.Path != tokenPath || req.Method != http.MethodPost {
			t.Errorf("unexpected auth request: %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if err := req.ParseForm(); err != nil {
			t.Errorf("parse form: %v", err)
		}
		if req.Form.Get("grant_type") != "refresh_token" || req.Form.Get("client_id") != ClientID {
			t.Errorf("form = %v", req.Form)
		}
		if req.Header.Get("x-freecode-machine-identity") != "test-identity" {
			t.Errorf("x-freecode-machine-identity = %q", req.Header.Get("x-freecode-machine-identity"))
		}
		if req.Header.Get("x-freecode-installation") != "h1_"+strings.Repeat("a", 64) {
			t.Errorf("x-freecode-installation = %q", req.Header.Get("x-freecode-installation"))
		}
		if err := checkDpopProof(req.Header.Get("dpop"), authSrv.URL+tokenPath, "POST", "", pub); err != nil {
			t.Errorf("token dpop proof: %v", err)
		}

		mu.Lock()
		tokenCalls++
		n := tokenCalls
		seenRefreshTokens = append(seenRefreshTokens, req.Form.Get("refresh_token"))
		mu.Unlock()
		w.Header().Set("content-type", "application/json")
		fmt.Fprintf(w, `{"access_token":"at_%d","refresh_token":"rt_%d","expires_in":3600}`, n, n)
	}))
	defer authSrv.Close()

	var muAPI sync.Mutex
	messageCalls := 0
	fundedCalls := 0
	var apiSrv *httptest.Server
	apiSrv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case messagesPath:
			muAPI.Lock()
			messageCalls++
			call := messageCalls
			muAPI.Unlock()
			if call == 1 {
				// 第一次返回 401，触发强制刷新后重试。
				w.WriteHeader(http.StatusUnauthorized)
				io.WriteString(w, `{"error":"token_expired"}`)
				return
			}
			if got := req.Header.Get("authorization"); got != "DPoP at_2" {
				t.Errorf("authorization = %q, want DPoP at_2", got)
			}
			if req.Header.Get("x-freecode-surface") != "desktop" || req.Header.Get("x-freecode-desktop-funded-catalog") != "1" {
				t.Errorf("surface headers = %q / %q", req.Header.Get("x-freecode-surface"), req.Header.Get("x-freecode-desktop-funded-catalog"))
			}
			if req.Header.Get("x-freecode-conversation") != "ses_test" {
				t.Errorf("x-freecode-conversation = %q", req.Header.Get("x-freecode-conversation"))
			}
			if req.Header.Get("x-freecode-conversation-created-at") != "1700000000000" {
				t.Errorf("x-freecode-conversation-created-at = %q", req.Header.Get("x-freecode-conversation-created-at"))
			}
			if err := checkDpopProof(req.Header.Get("dpop"), apiSrv.URL+messagesPath, "POST", sha256b64url("at_2"), pub); err != nil {
				t.Errorf("messages dpop proof: %v", err)
			}
			if got := req.Header.Get("user-agent"); got != engineUserAgent {
				t.Errorf("user-agent = %q, want %q", got, engineUserAgent)
			}
			if req.Header.Get("x-freecode-resumable") != "1" || req.Header.Get("x-freecode-inference-progress") != "1" {
				t.Errorf("resumable/progress headers = %q / %q", req.Header.Get("x-freecode-resumable"), req.Header.Get("x-freecode-inference-progress"))
			}
			resumeID := req.Header.Get("x-freecode-resume-id")
			resumeAt := req.Header.Get("x-freecode-resume-created-at")
			if resumeID == "" || req.Header.Get("x-freecode-resume-protocol") != "2" || resumeAt == "" {
				t.Errorf("resume headers id=%q protocol=%q created-at=%q", resumeID, req.Header.Get("x-freecode-resume-protocol"), resumeAt)
			}
			if req.Header.Get("content-encoding") != "gzip" {
				t.Errorf("content-encoding = %q", req.Header.Get("content-encoding"))
			}
			zr, zerr := gzip.NewReader(req.Body)
			if zerr != nil {
				t.Fatalf("request body is not gzip: %v", zerr)
			}
			body, _ := io.ReadAll(zr)
			zr.Close()
			var sent struct {
				Model           string `json:"model"`
				FreecodeAttempt struct {
					ID          string `json:"id"`
					Protocol    int    `json:"protocol"`
					CreatedAtMS int64  `json:"created_at_ms"`
				} `json:"freecode_attempt"`
			}
			if jerr := json.Unmarshal(body, &sent); jerr != nil {
				t.Fatalf("request body JSON: %v (%s)", jerr, body)
			}
			if sent.Model != "freecode/free" || sent.FreecodeAttempt.ID != resumeID || sent.FreecodeAttempt.Protocol != 2 || sent.FreecodeAttempt.CreatedAtMS == 0 {
				t.Errorf("request envelope = %+v (header id=%q)", sent, resumeID)
			}
			w.Header().Set("content-type", "text/event-stream")
			io.WriteString(w, "event: message_stop\ndata: {\"type\":\"message_stop\"}\n\n")
		case fundedModelsPath:
			muAPI.Lock()
			fundedCalls++
			muAPI.Unlock()
			if req.Header.Get("x-freecode-ember-fallback-v1") != "1" {
				t.Errorf("x-freecode-ember-fallback-v1 = %q", req.Header.Get("x-freecode-ember-fallback-v1"))
			}
			w.Header().Set("content-type", "application/json")
			io.WriteString(w, `{"defaultModel":"free","models":[{"id":"free","label":"DeepSeek 4.1 Flash 12-14"}]}`)
		case mediaPath:
			if req.Header.Get("x-freecode-conversation") != "ses_test" {
				t.Errorf("media x-freecode-conversation = %q", req.Header.Get("x-freecode-conversation"))
			}
			switch req.Method {
			case http.MethodHead:
				w.WriteHeader(http.StatusNotFound)
			case http.MethodPut:
				if ct := req.Header.Get("content-type"); ct != "image/png" {
					t.Errorf("media content-type = %q", ct)
				}
				got, _ := io.ReadAll(req.Body)
				if string(got) != "png-bytes" {
					t.Errorf("media payload = %q", got)
				}
				w.Header().Set("content-type", "application/json")
				io.WriteString(w, `{"url":"https://cdn.example/img.png"}`)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
			}
		default:
			t.Errorf("unexpected api request: %s %s", req.Method, req.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer apiSrv.Close()

	client := New(Options{OwnLogin: true, AuthOrigin: authSrv.URL, APIOrigin: apiSrv.URL})
	client.identityHdr = "test-identity"
	client.installID = "h1_" + strings.Repeat("a", 64)

	// 第一次请求：刷新得到 at_1，上游返回 401，强制刷新得到 at_2 后重试成功。
	resp, err := client.Messages(context.Background(), map[string]any{
		"model":      "freecode/free",
		"max_tokens": 16,
		"messages":   []any{map[string]any{"role": "user", "content": "hi"}},
	}, "ses_test", 1700000000000)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, body = %s", resp.StatusCode, body)
	}
	if !strings.Contains(string(body), "message_stop") {
		t.Fatalf("body = %s", body)
	}
	if tokenCalls != 2 {
		t.Fatalf("tokenCalls = %d, want 2", tokenCalls)
	}
	if len(seenRefreshTokens) != 2 || seenRefreshTokens[0] != "rt_initial" || seenRefreshTokens[1] != "rt_1" {
		t.Fatalf("refresh tokens sent = %v", seenRefreshTokens)
	}

	// 轮换后的 refresh token 应已回写到凭据文件。
	raw, err := os.ReadFile(OwnCredentialPath())
	if err != nil {
		t.Fatal(err)
	}
	var saved Credential
	if err := json.Unmarshal(raw, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.RefreshToken != "rt_2" {
		t.Fatalf("saved refreshToken = %q, want rt_2", saved.RefreshToken)
	}

	// funded-models 第二次调用应命中缓存。
	models, def, err := client.FundedModels(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(models) != 1 || models[0].ID != "free" || models[0].Label != "DeepSeek 4.1 Flash 12-14" || def != "free" {
		t.Fatalf("models = %+v, def = %q", models, def)
	}
	if _, _, err := client.FundedModels(context.Background()); err != nil {
		t.Fatal(err)
	}
	if fundedCalls != 1 {
		t.Fatalf("fundedCalls = %d, want 1 (cached)", fundedCalls)
	}

	// 图片上传：HEAD 404 后 PUT，返回 url。
	url, err := client.UploadMedia(context.Background(), "ses_test", "image/png", []byte("png-bytes"))
	if err != nil {
		t.Fatal(err)
	}
	if url != "https://cdn.example/img.png" {
		t.Fatalf("media url = %q", url)
	}

	// /health 信息。
	health := client.Health(context.Background())
	if health["ok"] != true || health["mode"] != "direct" {
		t.Fatalf("health = %v", health)
	}
	if ids, ok := health["models"].([]string); !ok || len(ids) != 1 || ids[0] != "freecode/free" {
		t.Fatalf("health models = %v", health["models"])
	}
	if health["defaultModel"] != "freecode/free" {
		t.Fatalf("health defaultModel = %v", health["defaultModel"])
	}
}
