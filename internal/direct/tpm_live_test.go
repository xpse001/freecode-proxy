package direct

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"os"
	"testing"
)

// TestLiveAttestationExchange drives challenge -> TPM activation -> verify
// directly. It needs a session with a pending server check; otherwise the
// challenge endpoint normally answers HTTP 400 invalid_request.
func TestLiveAttestationExchange(t *testing.T) {
	if os.Getenv("FREECODE_LIVE_ATTEST") != "1" {
		t.Skip("set FREECODE_LIVE_ATTEST=1 to run a live device-attestation exchange")
	}
	ctx := context.Background()
	c := New(Options{Debug: true})
	token, err := c.ensureToken(ctx, false)
	if err != nil {
		t.Fatalf("token: %v", err)
	}
	subject := jwtSubject(token)
	tr, err := openTPMTransport()
	if err != nil {
		t.Fatalf("open TPM: %v", err)
	}
	att, err := newTPMAttester(tr)
	if err != nil {
		t.Fatalf("attester: %v", err)
	}
	defer att.Close()
	var ch deviceChallenge
	if err := c.attestJSON(ctx, "challenge", att.Enrollment(), subject, &ch); err != nil {
		t.Fatalf("challenge: %v", err)
	}
	t.Logf("challenge received: id=%s blob=%d secret=%d", ch.ChallengeID, len(ch.CredentialBlob), len(ch.EncryptedSecret))
	activation, err := att.Activate(ch)
	if err != nil {
		t.Fatalf("activate: %v", err)
	}
	t.Logf("TPM activation produced secret of %d base64 bytes", len(activation.Secret))
	var verify deviceVerifyResult
	if err := c.attestJSON(ctx, "verify", activation, subject, &verify); err != nil {
		t.Fatalf("verify: %v", err)
	}
	t.Logf("verify result: verified=%v algorithm=%s", verify.Verified, verify.Algorithm)
	if !verify.Verified {
		t.Fatalf("server rejected proof")
	}
}

// TestLiveTPMAttester exercises the real Windows TPM. It is opt-in so the
// normal test suite remains hermetic and never touches hardware.
func TestLiveTPMAttester(t *testing.T) {
	if os.Getenv("FREECODE_LIVE_TPM") != "1" {
		t.Skip("set FREECODE_LIVE_TPM=1 to exercise the local TPM")
	}
	tr, err := openTPMTransport()
	if err != nil {
		t.Fatalf("open TPM: %v", err)
	}
	att, err := newTPMAttester(tr)
	if err != nil {
		_ = tr.Close()
		t.Fatalf("prepare attester: %v", err)
	}
	defer att.Close()
	e := att.Enrollment()
	if e.Kind != "tpm2" || len(e.EKCertChain) == 0 || e.AKPublic == "" {
		t.Fatalf("incomplete enrollment: %+v", e)
	}
	t.Logf("kind=%s ekCertChain=%d akPublicB64=%d", e.Kind, len(e.EKCertChain), len(e.AKPublic))
	for i, b64 := range e.EKCertChain {
		raw, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			t.Fatalf("cert %d base64: %v", i, err)
		}
		c, err := x509.ParseCertificate(raw)
		if err != nil {
			t.Fatalf("cert %d parse: %v", i, err)
		}
		t.Logf("cert[%d] bytes=%d subject=%q issuer=%q isCA=%v", i, len(raw), c.Subject.String(), c.Issuer.String(), c.IsCA)
	}
	ak, err := base64.StdEncoding.DecodeString(e.AKPublic)
	if err != nil {
		t.Fatalf("akPublic base64: %v", err)
	}
	if len(ak) < 2 || int(ak[0])<<8|int(ak[1]) != len(ak)-2 {
		t.Fatalf("akPublic is not a TPM2B_PUBLIC")
	}
	if os.Getenv("FREECODE_LIVE_ACTIVATE") == "1" {
		// A structurally valid but fake credential blob: StartAuthSession,
		// PolicySecret and ActivateCredential are all executed by the TPM. A
		// real server blob is needed for success; a TPM integrity/value error
		// from the final command shows the policy setup itself was accepted.
		fakeTPM2B := func(body []byte) string {
			wrapped := append([]byte{byte(len(body) >> 8), byte(len(body))}, body...)
			return base64.StdEncoding.EncodeToString(wrapped)
		}
		_, actErr := att.Activate(deviceChallenge{
			ChallengeID:     "local-selftest",
			CredentialBlob:  fakeTPM2B(make([]byte, 32)),
			EncryptedSecret: fakeTPM2B(make([]byte, 32)),
		})
		t.Logf("fake-blob activation reached final TPM check; err=%v", actErr)
	}
}
