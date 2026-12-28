package direct

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"time"
)

const deviceAttestationPath = "/v1/alpha/device-attestation/"

// ErrAttestationNotRequested means the poll endpoint returned checkId:null.
// It is a normal outcome, not a failure.
var ErrAttestationNotRequested = errors.New("device attestation not requested")

type deviceEnrollment struct {
	Kind        string   `json:"kind"`
	EKCertChain []string `json:"ekCertChain"`
	AKPublic    string   `json:"akPublic"`
}

type deviceChallenge struct {
	ChallengeID     string `json:"challengeId"`
	CredentialBlob  string `json:"credentialBlob"`
	EncryptedSecret string `json:"encryptedSecret"`
}

type deviceActivation struct {
	ChallengeID string `json:"challengeId"`
	Secret      string `json:"secret"`
}

type deviceVerifyResult struct {
	Verified  bool   `json:"verified"`
	Algorithm string `json:"algorithm"`
}

// jwtSubject extracts the "sub" claim from an access token when it is a JWT.
// Desktop sends it as x-freecode-analytics-subject on device-proof requests.
func jwtSubject(token string) string {
	parts := strings.Split(token, ".")
	if len(parts) < 2 {
		return ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ""
	}
	var claims struct {
		Sub string `json:"sub"`
	}
	if json.Unmarshal(payload, &claims) != nil {
		return ""
	}
	return claims.Sub
}

func (c *Client) attestPost(ctx context.Context, op string, payload any, subject string) (int, []byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return 0, nil, err
	}
	extra := map[string]string{}
	if subject != "" {
		extra["x-freecode-analytics-subject"] = subject
	}
	resp, err := c.do(ctx, http.MethodPost, deviceAttestationPath+op, raw, "application/json", extra)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func (c *Client) attestJSON(ctx context.Context, op string, payload any, subject string, out any) error {
	status, body, err := c.attestPost(ctx, op, payload, subject)
	if err != nil {
		return fmt.Errorf("device-attestation/%s: %w", op, err)
	}
	if status < 200 || status >= 300 {
		return fmt.Errorf("device-attestation/%s HTTP %d: %s", op, status, truncate(string(body), 400))
	}
	if out != nil {
		if err := json.Unmarshal(body, out); err != nil {
			return fmt.Errorf("解析 device-attestation/%s 响应失败: %v (%s)", op, err, truncate(string(body), 300))
		}
	}
	return nil
}

func (c *Client) reportAttestationOutcome(subject, checkID, outcome string) {
	ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
	defer cancel()
	payload := map[string]string{"checkId": checkID, "outcome": outcome}
	if _, _, err := c.attestPost(ctx, "result", payload, subject); err != nil && c.debug {
		log.Printf("[attest] 上报 outcome=%s 失败: %v", outcome, err)
	}
}

// AttestDevice runs one poll -> challenge -> TPM activation -> verify exchange.
//
// It returns ErrAttestationNotRequested when the server answers the poll with
// checkId:null. On success it returns the verified algorithm ("rsa" or "ecc").
// The mutex serialises access to the TPM and the access-token refresh path.
func (c *Client) AttestDevice(ctx context.Context) (string, error) {
	c.attestMu.Lock()
	defer c.attestMu.Unlock()

	token, err := c.ensureToken(ctx, false)
	if err != nil {
		return "", err
	}
	subject := jwtSubject(token)

	var poll struct {
		CheckID *string `json:"checkId"`
	}
	if err := c.attestJSON(ctx, "poll", struct{}{}, subject, &poll); err != nil {
		return "", err
	}
	if poll.CheckID == nil || *poll.CheckID == "" {
		if c.debug {
			log.Printf("[attest] poll: 服务端未要求设备证明 (checkId=null)")
		}
		return "", ErrAttestationNotRequested
	}
	checkID := *poll.CheckID
	if c.debug {
		log.Printf("[attest] poll: 收到设备证明任务 checkId=%s", checkID)
	}

	transport, err := openTPMTransport()
	if err != nil {
		c.reportAttestationOutcome(subject, checkID, "unavailable")
		return "", fmt.Errorf("打开 TPM 失败: %w", err)
	}
	att, err := newTPMAttester(transport)
	if err != nil {
		_ = transport.close()
		c.reportAttestationOutcome(subject, checkID, "failure")
		return "", err
	}
	defer att.Close()

	enrollment := att.Enrollment()
	if c.debug {
		log.Printf("[attest] TPM 已就绪 kind=%s 证书链=%d 级 AK=%d 字节", enrollment.Kind, len(enrollment.EKCertChain), len(enrollment.AKPublic))
	}
	var challenge deviceChallenge
	if err := c.attestJSON(ctx, "challenge", enrollment, subject, &challenge); err != nil {
		c.reportAttestationOutcome(subject, checkID, "failure")
		return "", err
	}
	activation, err := att.Activate(challenge)
	if err != nil {
		c.reportAttestationOutcome(subject, checkID, "failure")
		return "", fmt.Errorf("TPM 凭证激活失败: %w", err)
	}
	var verify deviceVerifyResult
	if err := c.attestJSON(ctx, "verify", activation, subject, &verify); err != nil {
		c.reportAttestationOutcome(subject, checkID, "failure")
		return "", err
	}
	if !verify.Verified || (verify.Algorithm != "rsa" && verify.Algorithm != "ecc") {
		c.reportAttestationOutcome(subject, checkID, "failure")
		return "", fmt.Errorf("设备证明未被接受: verified=%v algorithm=%q", verify.Verified, verify.Algorithm)
	}
	if c.debug {
		log.Printf("[attest] 设备证明通过 algorithm=%s", verify.Algorithm)
	}
	return verify.Algorithm, nil
}

// RunDeviceAttestation polls on the same cadence as the desktop runtime:
// shortly after startup and then every ten minutes. It blocks until ctx ends.
func (c *Client) RunDeviceAttestation(ctx context.Context) {
	const (
		initialDelay = 5 * time.Second
		pollInterval = 10 * time.Minute
		attemptLimit = 45 * time.Second
	)
	timer := time.NewTimer(initialDelay)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		attemptCtx, cancel := context.WithTimeout(ctx, attemptLimit)
		algorithm, err := c.AttestDevice(attemptCtx)
		cancel()
		switch {
		case errors.Is(err, ErrAttestationNotRequested):
			// Poll returns checkId:null during routine coverage checks.
		case err != nil && ctx.Err() == nil:
			log.Printf("[attest] 设备证明未完成: %v", err)
		case err == nil:
			log.Printf("[attest] 设备证明通过 (algorithm=%s)", algorithm)
		}
		timer.Reset(pollInterval)
	}
}

// attestOnForbidden reacts to the upstream gate that says a real desktop
// client is required. It returns true only when a fresh proof was accepted.
func (c *Client) attestOnForbidden(ctx context.Context) bool {
	attemptCtx, cancel := context.WithTimeout(ctx, 50*time.Second)
	defer cancel()
	algorithm, err := c.AttestDevice(attemptCtx)
	if err != nil {
		if c.debug && !errors.Is(err, ErrAttestationNotRequested) {
			log.Printf("[attest] 403 后补做设备证明失败: %v", err)
		}
		return false
	}
	log.Printf("[attest] 403 后补做设备证明通过 (algorithm=%s)", algorithm)
	return true
}
