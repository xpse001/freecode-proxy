package tpm

import (
	"bytes"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
)

// TPM 2.0 算法、命令码与句柄常量，与 device-tpm.mjs 保持一致。
const (
	algRSA    uint16 = 1
	algAES    uint16 = 6
	algSHA256 uint16 = 11
	algNull   uint16 = 16
	algECC    uint16 = 35
	algECDSA  uint16 = 24
	algCFB    uint16 = 67

	ccCreatePrimary      uint32 = 305
	ccActivateCredential uint32 = 327
	ccNVRead             uint32 = 334
	ccPolicySecret       uint32 = 337
	ccFlushContext       uint32 = 357
	ccNVReadPublic       uint32 = 361
	ccReadPublic         uint32 = 371
	ccStartAuthSession   uint32 = 374
)

const (
	stNoSessions uint16 = 0x8001
	stSessions   uint16 = 0x8002
)

const (
	rhNull        uint32 = 0x40000007 // 1073741831，空层级，用于创建 AK
	rhEndorsement uint32 = 0x4000000b // 1073741835，背书层级，用于 EK 与 PolicySecret
	rsPW          uint32 = 0x40000009 // 1073741833，密码会话句柄
)

const (
	maxCommandSize = 8192
	maxCertSize    = 3072
	maxChainCerts  = 4
	maxContexts    = 4

	ekAttrs uint32 = 196786 // 0x300B2：EK 公共模板属性
	akAttrs uint32 = 328818 // 0x50472：AK 公共模板属性
)

var (
	// emptyPolicyDigest 是 EK 模板的 authPolicy（PolicySecret(TPM_RH_ENDORSEMENT) 的摘要）。
	emptyPolicyDigest = mustHex("837197674484b3f81a90cc8d46a5d724fd52d76e06520b64f2a1da1b331469aa")
	// ekCandidates 把持久化 EK 句柄与其 NV 证书索引对应起来，顺序为先 RSA 后 ECC。
	ekCandidates = []ekCandidate{
		{algRSA, 0x01c00002, 0x81010001},
		{algECC, 0x01c0000a, 0x81010002},
	}
)

type ekCandidate struct {
	alg     uint16
	nvIndex uint32
	handle  uint32
}

func mustHex(s string) []byte {
	out, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return out
}

// ResponseError 是 TPM 返回的非零错误码。
type ResponseError struct {
	Code uint32
}

func (e *ResponseError) Error() string {
	if e.Code == 0 {
		return "TPM command unavailable"
	}
	return fmt.Sprintf("TPM command unavailable (TPM_RC 0x%x)", e.Code)
}

// AuthorizationDenied 判断错误码是否属于授权失败，用于决定 EK 创建失败时是否终止。
func (e *ResponseError) AuthorizationDenied() bool {
	if e.Code == 2337 || e.Code == 293 || e.Code == 303 {
		return true
	}
	masked := e.Code & 191
	return masked == 142 || masked == 162
}

func be16(v uint16) []byte {
	out := make([]byte, 2)
	binary.BigEndian.PutUint16(out, v)
	return out
}

func be32(v uint32) []byte {
	out := make([]byte, 4)
	binary.BigEndian.PutUint32(out, v)
	return out
}

func concat(parts ...[]byte) []byte {
	n := 0
	for _, p := range parts {
		n += len(p)
	}
	out := make([]byte, 0, n)
	for _, p := range parts {
		out = append(out, p...)
	}
	return out
}

// tpm2b 把字节串封装成 TPM2B（两字节大端长度 + 内容）。
func tpm2b(b []byte) []byte {
	return concat(be16(uint16(len(b))), b)
}

// authArea 构造一个授权会话条目。
func authArea(handle uint32, nonce []byte, attrs byte, hmac []byte) []byte {
	return concat(be32(handle), tpm2b(nonce), []byte{attrs}, tpm2b(hmac))
}

// passwordSession 构造密码授权会话（TPM_RS_PW）。
func passwordSession(auth []byte) []byte {
	return authArea(rsPW, nil, 0, auth)
}

// buildCommand 组装一条 TPM 2.0 命令。
func buildCommand(cc uint32, handles []uint32, params []byte, auths ...[]byte) ([]byte, error) {
	var authBytes []byte
	if len(auths) > 0 {
		for _, a := range auths {
			authBytes = append(authBytes, a...)
		}
	}
	var body []byte
	for _, h := range handles {
		body = append(body, be32(h)...)
	}
	if len(authBytes) > 0 {
		body = append(body, be32(uint32(len(authBytes)))...)
		body = append(body, authBytes...)
	}
	body = append(body, params...)

	total := 10 + len(body)
	if total > maxCommandSize {
		return nil, errors.New("TPM command too large")
	}
	tag := stNoSessions
	if len(auths) > 0 {
		tag = stSessions
	}
	out := make([]byte, 0, total)
	out = append(out, be16(tag)...)
	out = append(out, be32(uint32(total))...)
	out = append(out, be32(cc)...)
	out = append(out, body...)
	return out, nil
}

type reader struct {
	b []byte
	i int
}

func (r *reader) take(n int) ([]byte, error) {
	if n < 0 || r.i+n > len(r.b) {
		return nil, &ResponseError{}
	}
	start := r.i
	r.i += n
	return r.b[start:r.i], nil
}

func (r *reader) u16() (uint16, error) {
	b, err := r.take(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *reader) u32() (uint32, error) {
	b, err := r.take(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *reader) b2(limit int) ([]byte, error) {
	n, err := r.u16()
	if err != nil {
		return nil, err
	}
	if int(n) > limit {
		return nil, &ResponseError{}
	}
	return r.take(int(n))
}

func (r *reader) rest() int {
	return len(r.b) - r.i
}

type tpmResponse struct {
	handles []uint32
	params  *reader
}

// parseResponse 解析 TPM 响应头、句柄区、参数区与授权区。
func parseResponse(buf []byte, handleCount, authCount int) (*tpmResponse, error) {
	if len(buf) < 10 || len(buf) > maxCommandSize {
		return nil, &ResponseError{}
	}
	r := &reader{b: buf}
	tag, err := r.u16()
	if err != nil {
		return nil, err
	}
	size, err := r.u32()
	if err != nil {
		return nil, err
	}
	rc, err := r.u32()
	if err != nil {
		return nil, err
	}
	if size != uint32(len(buf)) {
		return nil, &ResponseError{}
	}
	if rc != 0 {
		return nil, &ResponseError{Code: rc}
	}
	wantTag := stNoSessions
	if authCount > 0 {
		wantTag = stSessions
	}
	if tag != wantTag {
		return nil, &ResponseError{}
	}

	handles := make([]uint32, 0, handleCount)
	for i := 0; i < handleCount; i++ {
		h, err := r.u32()
		if err != nil {
			return nil, err
		}
		handles = append(handles, h)
	}

	var paramsBytes []byte
	if authCount > 0 {
		paramSize, err := r.u32()
		if err != nil {
			return nil, err
		}
		paramsBytes, err = r.take(int(paramSize))
		if err != nil {
			return nil, err
		}
	} else {
		paramsBytes, err = r.take(r.rest())
		if err != nil {
			return nil, err
		}
	}

	for i := 0; i < authCount; i++ {
		if _, err := r.b2(64); err != nil { // nonceTPM
			return nil, err
		}
		if _, err := r.take(1); err != nil { // sessionAttributes
			return nil, err
		}
		if _, err := r.b2(64); err != nil { // hmac
			return nil, err
		}
	}
	if r.rest() != 0 {
		return nil, &ResponseError{}
	}
	return &tpmResponse{handles: handles, params: &reader{b: paramsBytes}}, nil
}

// ekTemplate 返回指定类型的 EK 公共模板（已封装为 TPM2B_PUBLIC）。
func ekTemplate(typ uint16) []byte {
	symAndScheme := concat(be16(algAES), be16(128), be16(algCFB), be16(algNull))
	inner := concat(be16(typ), be16(algSHA256), be32(ekAttrs), tpm2b(emptyPolicyDigest), symAndScheme)
	if typ == algRSA {
		inner = concat(inner, be16(2048), be32(0), tpm2b(make([]byte, 256)))
	} else {
		inner = concat(inner, be16(3), be16(algNull), tpm2b(make([]byte, 32)), tpm2b(make([]byte, 32)))
	}
	return tpm2b(inner)
}

// akTemplate 返回受限 ECDSA-P256 签名密钥 AK 的公共模板（已封装为 TPM2B_PUBLIC）。
func akTemplate(uniqueX []byte) []byte {
	inner := concat(
		be16(algECC), be16(algSHA256), be32(akAttrs), tpm2b(nil),
		be16(algNull),
		be16(algECDSA), be16(algSHA256),
		be16(3), be16(algNull),
		tpm2b(uniqueX), tpm2b(make([]byte, 32)),
	)
	return tpm2b(inner)
}

// tpmPublic 是 EK 公钥模板解析后的公钥。
type tpmPublic struct {
	rsa    *rsa.PublicKey
	eccRaw []byte // P-256 未压缩点：0x04 || X || Y
}

// parseEKPublic 解析并校验 TPMT_PUBLIC（输入为 TPM2B_PUBLIC）是否符合 EK 模板。
func parseEKPublic(wrapped []byte) (*tpmPublic, error) {
	outer := &reader{b: wrapped}
	pub, err := outer.b2(maxCommandSize)
	if err != nil || outer.rest() != 0 {
		return nil, &ResponseError{}
	}
	e := &reader{b: pub}
	typ, err := e.u16()
	if err != nil {
		return nil, err
	}
	if typ != algRSA && typ != algECC {
		return nil, &ResponseError{}
	}
	nameAlg, err := e.u16()
	if err != nil || nameAlg != algSHA256 {
		return nil, &ResponseError{}
	}
	attrs, err := e.u32()
	if err != nil || attrs != ekAttrs {
		return nil, &ResponseError{}
	}
	policy, err := e.b2(64)
	if err != nil || !bytes.Equal(policy, emptyPolicyDigest) {
		return nil, &ResponseError{}
	}
	// 对称算法 + scheme：AES-128-CFB + NULL
	for _, want := range []uint16{algAES, 128, algCFB, algNull} {
		v, err := e.u16()
		if err != nil || v != want {
			return nil, &ResponseError{}
		}
	}
	out := &tpmPublic{}
	if typ == algRSA {
		keyBits, err := e.u16()
		if err != nil || keyBits != 2048 {
			return nil, &ResponseError{}
		}
		exp, err := e.u32()
		if err != nil {
			return nil, err
		}
		if exp == 0 {
			exp = 65537
		}
		if exp != 65537 {
			return nil, &ResponseError{}
		}
		mod, err := e.b2(256)
		if err != nil || len(mod) != 256 {
			return nil, &ResponseError{}
		}
		if e.rest() != 0 {
			return nil, &ResponseError{}
		}
		out.rsa = &rsa.PublicKey{N: new(big.Int).SetBytes(mod), E: 65537}
		return out, nil
	}

	curveID, err := e.u16()
	if err != nil || curveID != 3 {
		return nil, &ResponseError{}
	}
	kdf, err := e.u16()
	if err != nil || kdf != algNull {
		return nil, &ResponseError{}
	}
	xBytes, err := e.b2(32)
	if err != nil || len(xBytes) != 32 {
		return nil, &ResponseError{}
	}
	yBytes, err := e.b2(32)
	if err != nil || len(yBytes) != 32 {
		return nil, &ResponseError{}
	}
	if e.rest() != 0 {
		return nil, &ResponseError{}
	}
	raw := concat([]byte{4}, xBytes, yBytes)
	if _, err := ecdh.P256().NewPublicKey(raw); err != nil {
		return nil, &ResponseError{}
	}
	out.eccRaw = raw
	return out, nil
}

// certMatchesPublic 比较证书公钥与 TPM 返回的 EK 公钥是否一致。
func certMatchesPublic(cert *x509.Certificate, pub *tpmPublic) bool {
	switch key := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.rsa != nil && key.E == pub.rsa.E && key.N.Cmp(pub.rsa.N) == 0
	case *ecdsa.PublicKey:
		if pub.eccRaw == nil || key.Curve.Params().Name != "P-256" {
			return false
		}
		ep, err := key.ECDH()
		if err != nil {
			return false
		}
		return bytes.Equal(ep.Bytes(), pub.eccRaw)
	default:
		return false
	}
}

// validateAKPublic 校验 AK 的 TPM2B_PUBLIC 是否符合创建时使用的模板。
func validateAKPublic(wrapped []byte) error {
	outer := &reader{b: wrapped}
	pub, err := outer.b2(maxCommandSize)
	if err != nil || outer.rest() != 0 {
		return &ResponseError{}
	}
	e := &reader{b: pub}
	for _, want := range []uint16{algECC, algSHA256} {
		v, err := e.u16()
		if err != nil || v != want {
			return &ResponseError{}
		}
	}
	attrs, err := e.u32()
	if err != nil || attrs != akAttrs {
		return &ResponseError{}
	}
	if policy, err := e.b2(maxCommandSize); err != nil || len(policy) != 0 {
		return &ResponseError{}
	}
	for _, want := range []uint16{algNull, algECDSA, algSHA256, 3, algNull} {
		v, err := e.u16()
		if err != nil || v != want {
			return &ResponseError{}
		}
	}
	for i := 0; i < 2; i++ {
		v, err := e.b2(32)
		if err != nil || len(v) != 32 {
			return &ResponseError{}
		}
	}
	if e.rest() != 0 {
		return &ResponseError{}
	}
	return nil
}

// publicName 计算 TPM2B_PUBLIC 对象名：nameAlg || H(pubArea)。
func publicName(wrapped []byte) ([]byte, error) {
	outer := &reader{b: wrapped}
	pub, err := outer.b2(maxCommandSize)
	if err != nil || outer.rest() != 0 {
		return nil, &ResponseError{}
	}
	if len(pub) < 4 || binary.BigEndian.Uint16(pub[2:4]) != algSHA256 {
		return nil, &ResponseError{}
	}
	sum := sha256.Sum256(pub)
	return concat(be16(algSHA256), sum[:]), nil
}

// decodeBase64Exact 严格校验标准 base64（无空白、长度受限、可规范化回编码）。
func decodeBase64Exact(s string, limit int) ([]byte, error) {
	if s == "" || len(s) > ((limit+2)/3)*4 {
		return nil, errors.New("invalid base64")
	}
	b, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(b) == 0 || len(b) > limit || base64.StdEncoding.EncodeToString(b) != s {
		return nil, errors.New("invalid base64")
	}
	return b, nil
}

// decodeTPM2BBase64 校验挑战中的 base64(TPM2B)，返回包含两字节长度前缀的原始字节。
func decodeTPM2BBase64(s string, limit int) ([]byte, error) {
	raw, err := decodeBase64Exact(s, limit+2)
	if err != nil {
		return nil, err
	}
	r := &reader{b: raw}
	body, err := r.b2(limit)
	if err != nil || len(body) == 0 || r.rest() != 0 {
		return nil, &ResponseError{}
	}
	return raw, nil
}
