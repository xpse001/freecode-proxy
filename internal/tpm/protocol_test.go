package tpm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"math/big"
	"testing"
	"time"
)

func TestBuildCommand(t *testing.T) {
	cmd, err := buildCommand(ccNVReadPublic, []uint32{0x01c00002}, nil)
	if err != nil {
		t.Fatal(err)
	}
	want := concat([]byte{0x80, 0x01}, be32(14), be32(ccNVReadPublic), be32(0x01c00002))
	if !bytes.Equal(cmd, want) {
		t.Fatalf("command = %x, want %x", cmd, want)
	}

	params := concat(be16(512), be16(0))
	auth := passwordSession(nil)
	cmd, err = buildCommand(ccNVRead, []uint32{0x01c00002, 0x01c00002}, params, auth)
	if err != nil {
		t.Fatal(err)
	}
	if cmd[0] != 0x80 || cmd[1] != 0x02 {
		t.Fatalf("tag = %x, want 8002", cmd[:2])
	}
	if got := int(cmd[2])<<24 | int(cmd[3])<<16 | int(cmd[4])<<8 | int(cmd[5]); got != len(cmd) {
		t.Fatalf("size field = %d, len = %d", got, len(cmd))
	}
	// 句柄区 8 字节之后是授权区大小。
	if got := int(cmd[18])<<24 | int(cmd[19])<<16 | int(cmd[20])<<8 | int(cmd[21]); got != len(auth) {
		t.Fatalf("auth size = %d, want %d", got, len(auth))
	}

	if _, err := buildCommand(ccNVRead, nil, make([]byte, maxCommandSize)); err == nil {
		t.Fatal("oversized command should fail")
	}
}

func TestParseResponse(t *testing.T) {
	// 无会话成功响应。
	params := tpm2b([]byte("abc"))
	resp := concat(be16(stNoSessions), be32(uint32(10+len(params))), be32(0), params)
	got, err := parseResponse(resp, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if b, err := got.params.b2(8192); err != nil || string(b) != "abc" {
		t.Fatalf("params = %q, %v", b, err)
	}

	// 有会话、带 1 个句柄的成功响应。
	handle := be32(0x80000001)
	paramBytes := be16(32)
	authArea := concat(tpm2b(make([]byte, 32)), []byte{0}, tpm2b(make([]byte, 32)), tpm2b(nil), []byte{0}, tpm2b(nil))
	body := concat(handle, be32(uint32(len(paramBytes))), paramBytes, authArea)
	resp = concat(be16(stSessions), be32(uint32(10+len(body))), be32(0), body)
	got, err = parseResponse(resp, 1, 2)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.handles) != 1 || got.handles[0] != 0x80000001 {
		t.Fatalf("handles = %v", got.handles)
	}
	if n, err := got.params.u16(); err != nil || n != 32 {
		t.Fatalf("param u16 = %d, %v", n, err)
	}

	// 非零 TPM_RC 必须作为 ResponseError 返回。
	respErr := concat(be16(stNoSessions), be32(10), be32(0x18e))
	_, err = parseResponse(respErr, 0, 0)
	var re *ResponseError
	if !errors.As(err, &re) || re.Code != 0x18e || !re.AuthorizationDenied() {
		t.Fatalf("err = %v", err)
	}
	if !(&ResponseError{Code: 2337}).AuthorizationDenied() || (&ResponseError{Code: 1}).AuthorizationDenied() {
		t.Fatal("unexpected AuthorizationDenied result")
	}

	// 长度不一致、会话数不匹配、尾部多余字节都应拒绝。
	bad := append([]byte(nil), resp...)
	bad[5]++
	if _, err := parseResponse(bad, 1, 2); err == nil {
		t.Fatal("size mismatch should fail")
	}
	if _, err := parseResponse(resp, 0, 0); err == nil {
		t.Fatal("tag/auth count mismatch should fail")
	}
	if _, err := parseResponse(append(append([]byte(nil), respErr...), 0), 0, 0); err == nil {
		t.Fatal("trailing byte should fail")
	}
}

// syntheticEKPublic 组装一个与 EK 模板一致的 TPM2B_PUBLIC，用于解析与匹配测试。
func syntheticEKPublicRSA(pub *rsa.PublicKey) []byte {
	modulus := make([]byte, 256)
	pub.N.FillBytes(modulus)
	inner := concat(
		be16(algRSA), be16(algSHA256), be32(ekAttrs), tpm2b(emptyPolicyDigest),
		be16(algAES), be16(128), be16(algCFB), be16(algNull),
		be16(2048), be32(65537), tpm2b(modulus),
	)
	return tpm2b(inner)
}

func syntheticEKPublicECC(pub *ecdsa.PublicKey) []byte {
	encoded, err := pub.ECDH()
	if err != nil {
		panic(err)
	}
	raw := encoded.Bytes() // 0x04 || X(32) || Y(32)
	inner := concat(
		be16(algECC), be16(algSHA256), be32(ekAttrs), tpm2b(emptyPolicyDigest),
		be16(algAES), be16(128), be16(algCFB), be16(algNull),
		be16(3), be16(algNull), tpm2b(raw[1:33]), tpm2b(raw[33:65]),
	)
	return tpm2b(inner)
}

func TestParseEKPublicAndMatch(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := parseEKPublic(syntheticEKPublicRSA(&rsaKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if !certMatchesPublic(&x509.Certificate{PublicKey: &rsaKey.PublicKey}, pub) {
		t.Fatal("RSA EK public should match its certificate")
	}
	otherRSA, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	if certMatchesPublic(&x509.Certificate{PublicKey: &otherRSA.PublicKey}, pub) {
		t.Fatal("different RSA key should not match")
	}

	eccKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err = parseEKPublic(syntheticEKPublicECC(&eccKey.PublicKey))
	if err != nil {
		t.Fatal(err)
	}
	if !certMatchesPublic(&x509.Certificate{PublicKey: &eccKey.PublicKey}, pub) {
		t.Fatal("ECC EK public should match its certificate")
	}
	otherECC, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	if certMatchesPublic(&x509.Certificate{PublicKey: &otherECC.PublicKey}, pub) {
		t.Fatal("different ECC key should not match")
	}

	// 篡改属性、模板或坐标必须被拒绝。
	tampered := syntheticEKPublicECC(&eccKey.PublicKey)
	tampered[8] ^= 0xff
	if _, err := parseEKPublic(tampered); err == nil {
		t.Fatal("tampered attributes should fail")
	}
	zeroECC := concat(
		be16(algECC), be16(algSHA256), be32(ekAttrs), tpm2b(emptyPolicyDigest),
		be16(algAES), be16(128), be16(algCFB), be16(algNull),
		be16(3), be16(algNull), tpm2b(make([]byte, 32)), tpm2b(make([]byte, 32)),
	)
	if _, err := parseEKPublic(tpm2b(zeroECC)); err == nil {
		t.Fatal("point not on curve should fail")
	}
}

func TestAKTemplateAndName(t *testing.T) {
	unique := bytes.Repeat([]byte{0x5a}, 32)
	wrapped := akTemplate(unique)
	if err := validateAKPublic(wrapped); err != nil {
		t.Fatalf("validateAKPublic: %v", err)
	}

	outer := &reader{b: wrapped}
	inner, err := outer.b2(maxCommandSize)
	if err != nil || outer.rest() != 0 {
		t.Fatal("invalid AK template wrapper")
	}
	name, err := publicName(wrapped)
	if err != nil {
		t.Fatal(err)
	}
	if len(name) != 34 || !bytes.Equal(name[:2], be16(algSHA256)) {
		t.Fatalf("name = %x", name)
	}
	sum := sha256.Sum256(inner)
	if !bytes.Equal(name[2:], sum[:]) {
		t.Fatal("name digest mismatch")
	}

	bad := append([]byte(nil), wrapped...)
	bad[8] ^= 1 // 破坏对象属性字段
	if err := validateAKPublic(bad); err == nil {
		t.Fatal("tampered AK public should fail")
	}
}

func TestBase64Validation(t *testing.T) {
	raw := tpm2b([]byte{1, 2, 3, 4})
	encoded := base64.StdEncoding.EncodeToString(raw)
	got, err := decodeTPM2BBase64(encoded, 512)
	if err != nil || !bytes.Equal(got, raw) {
		t.Fatalf("decodeTPM2BBase64 = %x, %v", got, err)
	}
	badCases := []string{
		"",
		"!!!!",
		encoded + " ",
		base64.StdEncoding.EncodeToString([]byte{0, 4, 1, 2, 3}), // 前缀长度与内容不一致
		base64.StdEncoding.EncodeToString([]byte{0, 0}),          // 空 TPM2B
		base64.StdEncoding.EncodeToString([]byte{0, 1, 1, 0}),    // 尾部多余字节
		"AB==", // 非规范编码
	}
	for _, s := range badCases {
		if _, err := decodeTPM2BBase64(s, 512); err == nil {
			t.Errorf("decodeTPM2BBase64(%q) should fail", s)
		}
	}
	if _, err := decodeBase64Exact(encoded, 2); err == nil {
		t.Fatal("limit should be enforced")
	}
}

func TestParseDERCertificatesAndIssuedBy(t *testing.T) {
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Test EK CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		SubjectKeyId:          []byte{1, 2, 3, 4},
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "Test EK Leaf"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caCert, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafCert, err := x509.ParseCertificate(leafDER)
	if err != nil {
		t.Fatal(err)
	}

	certs := parseDERCertificates(append(append([]byte(nil), leafDER...), caDER...))
	if len(certs) != 2 || certs[0].Subject.CommonName != "Test EK Leaf" || certs[1].Subject.CommonName != "Test EK CA" {
		t.Fatalf("parsed certs = %d", len(certs))
	}
	if !issuedBy(leafCert, caCert) {
		t.Fatal("leaf should be issued by CA")
	}
	if issuedBy(caCert, leafCert) {
		t.Fatal("CA should not be issued by leaf")
	}
	if got := parseDERCertificates([]byte{0x01, 0x02}); len(got) != 0 {
		t.Fatalf("garbage should yield no certs, got %d", len(got))
	}
	if got := parseDERCertificates(leafDER[:10]); len(got) != 0 {
		t.Fatalf("truncated DER should yield no certs, got %d", len(got))
	}
}

type failingTransport struct{}

func (failingTransport) Submit(context.Context, []byte) ([]byte, error) {
	return nil, errors.New("boom")
}
func (failingTransport) Certificates(context.Context) ([]string, error) { return nil, nil }
func (failingTransport) CertificateChain(context.Context, string) ([]string, error) {
	return nil, nil
}
func (failingTransport) Close() error { return nil }

func TestRunUnavailable(t *testing.T) {
	if got := Run(context.Background(), func(context.Context) (Transport, error) {
		return nil, ErrUnavailable
	}, nil); got != "unavailable" {
		t.Fatalf("status = %q", got)
	}
	if got := Run(context.Background(), func(context.Context) (Transport, error) {
		return failingTransport{}, nil
	}, nil); got != "unavailable" {
		t.Fatalf("status = %q", got)
	}
}
