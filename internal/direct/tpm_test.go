package direct

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"testing"
)

func TestTPMCommandEncoding(t *testing.T) {
	if got, want := hex.EncodeToString(tpmPassword(nil)), "400000090000000000"; got != want {
		t.Fatalf("password auth = %s, want %s", got, want)
	}
	if got, want := hex.EncodeToString(tpmPassword([]byte{0xaa})), "400000090000000001aa"; got != want {
		t.Fatalf("password auth with secret = %s, want %s", got, want)
	}
	cmd, err := tpmBuildCommand(tpmCCFlushContext, []uint32{0x03000000}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	// TPM_ST_NO_SESSIONS, size=14, TPM_CC_FlushContext, handle.
	want := "8001" + "0000000e" + "00000165" + "03000000"
	if got := hex.EncodeToString(cmd); got != want {
		t.Fatalf("FlushContext command = %s, want %s", got, want)
	}
}

func TestTPMResponseParsing(t *testing.T) {
	// Successful TPM2_StartAuthSession response: one handle, 32-byte nonceTPM,
	// and one password-session auth response with no nonce/HMAC.
	resp := tpmCat(
		tpmBE16(tpmSTSessions), tpmBE32(10+4+4+34+5), tpmBE32(0),
		tpmBE32(0x03000000),
		tpmBE32(34), tpm2b(bytes.Repeat([]byte{0x5a}, 32)),
		tpm2b(nil), []byte{0}, tpm2b(nil),
	)
	parsed, err := tpmParseResponse(resp, 1, 1)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(parsed.handles) != 1 || parsed.handles[0] != 0x03000000 {
		t.Fatalf("handles = %x", parsed.handles)
	}
	if nonce := parsed.params.b2(64); len(nonce) != 32 || parsed.params.remaining() != 0 {
		t.Fatalf("nonce len=%d remaining=%d", len(nonce), parsed.params.remaining())
	}
	bad := append([]byte(nil), resp...)
	bad[6], bad[7], bad[8], bad[9] = 0, 0, 0, 0x9a
	if _, err := tpmParseResponse(bad, 1, 1); err == nil {
		t.Fatal("expected TPM error status to be rejected")
	}
}

func TestTPMCredentialParamValidation(t *testing.T) {
	valid := base64.StdEncoding.EncodeToString(tpm2b(bytes.Repeat([]byte{0x42}, 32)))
	if _, err := tpmDecodeCredentialParam(valid, 512); err != nil {
		t.Fatalf("valid TPM2B rejected: %v", err)
	}
	if _, err := tpmDecodeCredentialParam(base64.StdEncoding.EncodeToString(make([]byte, 32)), 512); err == nil {
		t.Fatal("raw blob without TPM2B length prefix was accepted")
	}
	if _, err := tpmDecodeCredentialParam("not base64!", 512); err == nil {
		t.Fatal("invalid base64 was accepted")
	}
}
