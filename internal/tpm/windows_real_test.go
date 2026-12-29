//go:build windows

package tpm

import (
	"context"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"testing"
	"time"
)

func TestValidCommandFilter(t *testing.T) {
	allowed := []uint32{ccCreatePrimary, ccActivateCredential, ccNVRead, ccPolicySecret,
		ccFlushContext, ccNVReadPublic, ccReadPublic, ccStartAuthSession}
	for _, cc := range allowed {
		cmd, err := buildCommand(cc, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		if !validCommand(cmd) {
			t.Errorf("cc %d should be allowed", cc)
		}
		cmd[9]++ // 改成未知命令码
		if validCommand(cmd) {
			t.Errorf("unknown command for cc %d should be rejected", cc)
		}
	}
	valid, _ := buildCommand(ccNVReadPublic, []uint32{1}, nil)
	badTag := append([]byte(nil), valid...)
	badTag[0] = 0x00
	if validCommand(badTag) {
		t.Error("bad tag should be rejected")
	}
	badSize := append([]byte(nil), valid...)
	badSize[5]++
	if validCommand(badSize) {
		t.Error("size mismatch should be rejected")
	}
	if validCommand(make([]byte, 9)) || validCommand(make([]byte, maxCommandSize+1)) {
		t.Error("length bounds should be enforced")
	}
}

func openRealTransport(t *testing.T) Transport {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	tr, err := Open(ctx)
	if err != nil {
		if errors.Is(err, ErrUnavailable) || errors.Is(err, context.DeadlineExceeded) {
			t.Skipf("本机没有可用的 TPM/TBS: %v", err)
		}
		t.Fatalf("Open: %v", err)
	}
	return tr
}

func TestRealTPMEnrollment(t *testing.T) {
	tr := openRealTransport(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	engine, err := Attest(ctx, tr, WithLifetime(5*time.Second))
	if err != nil {
		t.Fatalf("Attest: %v", err)
	}
	defer engine.Close()

	enrollment := engine.Enrollment()
	if enrollment.Kind != "tpm2" {
		t.Fatalf("kind = %q", enrollment.Kind)
	}
	if len(enrollment.EKCertChain) == 0 || len(enrollment.EKCertChain) > maxChainCerts {
		t.Fatalf("EKCertChain length = %d", len(enrollment.EKCertChain))
	}
	for i, encoded := range enrollment.EKCertChain {
		der, err := base64.StdEncoding.DecodeString(encoded)
		if err != nil {
			t.Fatalf("chain[%d] base64: %v", i, err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatalf("chain[%d] parse: %v", i, err)
		}
		t.Logf("chain[%d] subject=%q issuer=%q ca=%v", i, cert.Subject.CommonName, cert.Issuer.CommonName, cert.IsCA)
	}
	akPub, err := base64.StdEncoding.DecodeString(enrollment.AKPublic)
	if err != nil {
		t.Fatalf("akPublic base64: %v", err)
	}
	if err := validateAKPublic(akPub); err != nil {
		t.Fatalf("akPublic invalid: %v", err)
	}
}

func TestRealTPMAttestationFlow(t *testing.T) {
	openRealTransport(t).Close() // 先确认本机有可用 TPM，没有则跳过。
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	status := Run(ctx, Open, newTestExchange(t))
	if status != "rsa" && status != "ecc" {
		t.Fatalf("Run status = %q, want rsa or ecc", status)
	}
	t.Logf("attestation flow succeeded with EK algorithm %q", status)
}

func TestRealTPMECCAttestationFlow(t *testing.T) {
	openRealTransport(t).Close()
	// 临时把 ECC EK 排在前面，覆盖 ECC 模板、ECDH MakeCredential 与激活路径。
	old := append([]ekCandidate(nil), ekCandidates...)
	ekCandidates = []ekCandidate{{algECC, 0x01c0000a, 0x81010002}, {algRSA, 0x01c00002, 0x81010001}}
	defer func() { ekCandidates = old }()

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	status := Run(ctx, Open, newTestExchange(t))
	if status != "ecc" {
		t.Fatalf("Run status = %q, want ecc", status)
	}
}
