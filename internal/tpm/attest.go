package tpm

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sync"
	"time"
)

var (
	// ErrClosed 表示证明引擎已关闭。
	ErrClosed = errors.New("TPM attestation session closed")
	// ErrUsed 表示 Activate 只能调用一次。
	ErrUsed = errors.New("TPM attestation already activated")
)

const (
	defaultLifetime = 90 * time.Second
	// nvAttrsRequired 是 EK 证书 NV 索引必须包含的属性位（0x02040000）。
	nvAttrsRequired uint32 = 33816576
)

// Enrollment 是发往服务端 challenge 接口的 TPM 注册信息。
type Enrollment struct {
	Kind        string   `json:"kind"`
	EKCertChain []string `json:"ekCertChain"`
	AKPublic    string   `json:"akPublic"`
}

// Challenge 是服务端返回的激活挑战。
type Challenge struct {
	ChallengeID     string `json:"challengeId"`
	CredentialBlob  string `json:"credentialBlob"`
	EncryptedSecret string `json:"encryptedSecret"`
}

// Proof 是 ActivateCredential 解出的秘密，回传给服务端 verify 接口。
type Proof struct {
	ChallengeID string `json:"challengeId"`
	Secret      string `json:"secret"`
}

type engineOptions struct {
	random   io.Reader
	lifetime time.Duration
}

// Option 用于调整证明引擎的随机源或会话有效期（主要供测试使用）。
type Option func(*engineOptions)

// WithRandom 指定生成 nonce、AK 授权值与种子所用的随机源。
func WithRandom(r io.Reader) Option {
	return func(o *engineOptions) { o.random = r }
}

// WithLifetime 指定未激活会话自动关闭前的等待时间。
func WithLifetime(d time.Duration) Option {
	return func(o *engineOptions) { o.lifetime = d }
}

// Engine 是一次 TPM 证明会话：持有 EK、临时 AK 和待服务端激活的状态。
type Engine struct {
	tr       Transport
	random   io.Reader
	lifetime time.Duration

	mu       sync.Mutex
	contexts []uint32
	closed   bool
	used     bool
	closeErr error
	timer    *time.Timer

	ekHandle uint32
	ekCert   *x509.Certificate
	chain    []string
	akHandle uint32
	akPub    []byte
	akAuth   []byte

	certsLoaded bool
	certs       []*x509.Certificate
	certsErr    error
}

// Attest 在给定传输层上完成注册初始化：选择 EK、创建 AK 并返回可用的证明引擎。
// 失败时会关闭传输层。
func Attest(ctx context.Context, tr Transport, opts ...Option) (*Engine, error) {
	if tr == nil {
		return nil, ErrUnavailable
	}
	cfg := engineOptions{random: rand.Reader, lifetime: defaultLifetime}
	for _, opt := range opts {
		opt(&cfg)
	}
	if cfg.random == nil {
		cfg.random = rand.Reader
	}
	e := &Engine{tr: tr, random: cfg.random, lifetime: cfg.lifetime}
	if err := e.init(ctx); err != nil {
		_ = e.Close()
		return nil, err
	}
	if e.lifetime > 0 {
		e.timer = time.AfterFunc(e.lifetime, func() { _ = e.Close() })
	}
	return e, nil
}

// Enrollment 返回注册信息（可重复调用，返回副本）。
func (e *Engine) Enrollment() Enrollment {
	e.mu.Lock()
	defer e.mu.Unlock()
	return Enrollment{
		Kind:        "tpm2",
		EKCertChain: append([]string(nil), e.chain...),
		AKPublic:    base64.StdEncoding.EncodeToString(e.akPub),
	}
}

// Close 清理临时 TPM 对象并关闭传输层，可重复调用。
func (e *Engine) Close() error {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.closeLocked()
}

func (e *Engine) closeLocked() error {
	if e.closed {
		return e.closeErr
	}
	e.closed = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	// 逆序清理所有仍被跟踪的临时对象/会话，对应官方实现的 H() 与 P()。
	for len(e.contexts) > 0 {
		h := e.contexts[len(e.contexts)-1]
		e.contexts = e.contexts[:len(e.contexts)-1]
		_, _ = e.command(context.Background(), ccFlushContext, []uint32{h}, nil, 0)
	}
	for i := range e.akAuth {
		e.akAuth[i] = 0
	}
	e.closeErr = e.tr.Close()
	return e.closeErr
}

// Activate 使用服务端挑战调用 ActivateCredential 并返回秘密。
// 与官方实现一致，调用后（无论成功失败）引擎都会关闭，且只能调用一次。
func (e *Engine) Activate(ctx context.Context, ch Challenge) (Proof, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.closed {
		return Proof{}, ErrClosed
	}
	if e.used {
		return Proof{}, ErrUsed
	}
	e.used = true
	if e.timer != nil {
		e.timer.Stop()
		e.timer = nil
	}
	defer func() { _ = e.closeLocked() }()

	if !validChallengeID(ch.ChallengeID) {
		return Proof{}, &ResponseError{}
	}
	credentialBlob, err := decodeTPM2BBase64(ch.CredentialBlob, 512)
	if err != nil {
		return Proof{}, err
	}
	encryptedSecret, err := decodeTPM2BBase64(ch.EncryptedSecret, 512)
	if err != nil {
		return Proof{}, err
	}

	nonceCaller, err := e.randomBytes(32)
	if err != nil {
		return Proof{}, err
	}
	params := concat(tpm2b(nonceCaller), tpm2b(nil), []byte{1}, be16(algNull), be16(algSHA256))
	resp, err := e.command(ctx, ccStartAuthSession, []uint32{rhNull, rhNull}, params, 1)
	if err != nil {
		return Proof{}, err
	}
	session := resp.handles[0]
	if err := e.trackContext(session, 0x03); err != nil {
		_, _ = e.command(ctx, ccFlushContext, []uint32{session}, nil, 0)
		return Proof{}, err
	}
	if _, err := resp.params.b2(64); err != nil { // nonceTPM
		return Proof{}, err
	}
	if resp.params.rest() != 0 {
		return Proof{}, &ResponseError{}
	}

	// PolicySecret(TPM_RH_ENDORSEMENT) 满足 EK 的 adminWithPolicy 授权。
	policyParams := concat(tpm2b(nil), tpm2b(nil), tpm2b(nil), be32(0))
	if _, err := e.command(ctx, ccPolicySecret, []uint32{rhEndorsement, session}, policyParams, 0, passwordSession(nil)); err != nil {
		return Proof{}, err
	}

	policyNonce, err := e.randomBytes(32)
	if err != nil {
		return Proof{}, err
	}
	policySession := authArea(session, policyNonce, 1, nil) // continueSession = 1
	resp, err = e.command(
		ctx, ccActivateCredential,
		[]uint32{e.akHandle, e.ekHandle},
		concat(credentialBlob, encryptedSecret),
		0,
		passwordSession(e.akAuth),
		policySession,
	)
	if err != nil {
		return Proof{}, err
	}
	secret, err := resp.params.b2(32)
	if err != nil || len(secret) != 32 || resp.params.rest() != 0 {
		return Proof{}, &ResponseError{}
	}
	return Proof{
		ChallengeID: ch.ChallengeID,
		Secret:      base64.StdEncoding.EncodeToString(secret),
	}, nil
}

func (e *Engine) init(ctx context.Context) error {
	var ekCert *x509.Certificate
	var ekHandle uint32
	for _, cand := range ekCandidates {
		cert, err := e.candidateCert(ctx, cand.alg, cand.nvIndex)
		if err != nil || cert == nil {
			continue
		}
		// 优先复用持久化的 EK 句柄，公钥与证书一致才采纳。
		if pub, err := e.readPublic(ctx, cand.handle); err == nil && certMatchesPublic(cert, pub) {
			ekCert, ekHandle = cert, cand.handle
			break
		}
		// 否则在背书层级按模板临时创建 EK，用完由 Close 清理。
		handle, pub, err := e.createPrimary(ctx, rhEndorsement, ekTemplate(cand.alg), nil)
		if err != nil {
			var re *ResponseError
			if errors.As(err, &re) && re.AuthorizationDenied() {
				return err
			}
			continue
		}
		if ekPub, perr := parseEKPublic(pub); perr == nil && certMatchesPublic(cert, ekPub) {
			ekCert, ekHandle = cert, handle
			break
		}
		e.flushHandle(ctx, handle)
	}
	if ekCert == nil || ekHandle == 0 {
		return &ResponseError{}
	}
	e.ekCert, e.ekHandle = ekCert, ekHandle
	e.chain = e.buildCertChain(ctx, ekCert)

	akAuth, err := e.randomBytes(32)
	if err != nil {
		return err
	}
	unique, err := e.randomBytes(32)
	if err != nil {
		return err
	}
	akHandle, akPub, err := e.createPrimary(ctx, rhNull, akTemplate(unique), akAuth)
	if err != nil {
		return err
	}
	if err := validateAKPublic(akPub); err != nil {
		e.flushHandle(ctx, akHandle)
		return err
	}
	e.akHandle, e.akPub, e.akAuth = akHandle, akPub, akAuth
	return nil
}

func validChallengeID(s string) bool {
	if len(s) < 1 || len(s) > 256 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9':
		case c == '_' || c == '.' || c == ':' || c == '-':
		default:
			return false
		}
	}
	return true
}

func (e *Engine) randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(e.random, b); err != nil {
		return nil, err
	}
	return b, nil
}

func (e *Engine) trackContext(handle uint32, allowedTop ...byte) error {
	top := byte(handle >> 24)
	ok := false
	for _, want := range allowedTop {
		if top == want {
			ok = true
			break
		}
	}
	if !ok || len(e.contexts) >= maxContexts {
		return &ResponseError{}
	}
	for _, h := range e.contexts {
		if h == handle {
			return &ResponseError{}
		}
	}
	e.contexts = append(e.contexts, handle)
	return nil
}

func (e *Engine) removeContext(handle uint32) bool {
	for i, h := range e.contexts {
		if h == handle {
			e.contexts = append(e.contexts[:i], e.contexts[i+1:]...)
			return true
		}
	}
	return false
}

func (e *Engine) flushHandle(ctx context.Context, handle uint32) {
	if e.removeContext(handle) {
		_, _ = e.command(ctx, ccFlushContext, []uint32{handle}, nil, 0)
	}
}

func (e *Engine) command(ctx context.Context, cc uint32, handles []uint32, params []byte, respHandleCount int, auths ...[]byte) (*tpmResponse, error) {
	cmd, err := buildCommand(cc, handles, params, auths...)
	if err != nil {
		return nil, err
	}
	resp, err := e.tr.Submit(ctx, cmd)
	if err != nil {
		return nil, err
	}
	return parseResponse(resp, respHandleCount, len(auths))
}

// candidateCert 先读取 TPM NV 索引里的厂商 EK 证书，失败时回退到传输层提供的证书列表。
func (e *Engine) candidateCert(ctx context.Context, typ uint16, nvIndex uint32) (*x509.Certificate, error) {
	if der, err := e.readNVCert(ctx, nvIndex); err == nil {
		if cert, err := x509.ParseCertificate(der); err == nil {
			return cert, nil
		}
	}
	certs, err := e.transportCertificates(ctx)
	if err != nil {
		return nil, err
	}
	for _, cert := range certs {
		switch typ {
		case algRSA:
			if _, ok := cert.PublicKey.(*rsa.PublicKey); ok {
				return cert, nil
			}
		case algECC:
			if _, ok := cert.PublicKey.(*ecdsa.PublicKey); ok {
				return cert, nil
			}
		}
	}
	return nil, ErrUnavailable
}

func (e *Engine) transportCertificates(ctx context.Context) ([]*x509.Certificate, error) {
	if e.certsLoaded {
		return e.certs, e.certsErr
	}
	e.certsLoaded = true
	list, err := e.tr.Certificates(ctx)
	if err != nil {
		e.certsErr = err
		return nil, err
	}
	if len(list) > maxChainCerts {
		e.certsErr = errors.New("too many EK certificates")
		return nil, e.certsErr
	}
	for _, s := range list {
		der, err := decodeBase64Exact(s, maxCertSize)
		if err != nil {
			e.certsErr = err
			return nil, err
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			e.certsErr = err
			return nil, err
		}
		e.certs = append(e.certs, cert)
	}
	return e.certs, nil
}

// nvPublicSize 读取 NV 索引的公开信息并校验 EK 证书索引的属性与长度。
func (e *Engine) nvPublicSize(ctx context.Context, index uint32) (int, error) {
	resp, err := e.command(ctx, ccNVReadPublic, []uint32{index}, nil, 0)
	if err != nil {
		return 0, err
	}
	outer, err := resp.params.b2(maxCommandSize)
	if err != nil {
		return 0, err
	}
	b := &reader{b: outer}
	gotIndex, err := b.u32()
	if err != nil || gotIndex != index {
		return 0, &ResponseError{}
	}
	if _, err := b.u16(); err != nil { // nameAlg
		return 0, err
	}
	attrs, err := b.u32()
	if err != nil {
		return 0, err
	}
	if _, err := b.b2(maxCommandSize); err != nil { // authPolicy
		return 0, err
	}
	size, err := b.u16()
	if err != nil {
		return 0, err
	}
	if b.rest() != 0 || size == 0 || int(size) > maxCertSize || attrs&nvAttrsRequired != nvAttrsRequired {
		return 0, &ResponseError{}
	}
	return int(size), nil
}

// readNVCert 分块读取 NV 索引中的完整 EK 证书。
func (e *Engine) readNVCert(ctx context.Context, index uint32) ([]byte, error) {
	size, err := e.nvPublicSize(ctx, index)
	if err != nil {
		return nil, err
	}
	out := make([]byte, 0, size)
	for offset := 0; offset < size; {
		n := size - offset
		if n > 512 {
			n = 512
		}
		params := concat(be16(uint16(n)), be16(uint16(offset)))
		resp, err := e.command(ctx, ccNVRead, []uint32{index, index}, params, 0, passwordSession(nil))
		if err != nil {
			return nil, err
		}
		data, err := resp.params.b2(maxCommandSize)
		if err != nil || len(data) == 0 || resp.params.rest() != 0 {
			return nil, &ResponseError{}
		}
		out = append(out, data...)
		offset += len(data)
	}
	return out, nil
}

func (e *Engine) readPublic(ctx context.Context, handle uint32) (*tpmPublic, error) {
	resp, err := e.command(ctx, ccReadPublic, []uint32{handle}, nil, 0)
	if err != nil {
		return nil, err
	}
	pubBytes, err := resp.params.b2(maxCommandSize)
	if err != nil {
		return nil, err
	}
	return parseEKPublic(tpm2b(pubBytes))
}

func (e *Engine) createPrimary(ctx context.Context, primaryHandle uint32, template, userAuth []byte) (uint32, []byte, error) {
	sensitive := tpm2b(concat(tpm2b(userAuth), tpm2b(nil)))
	params := concat(sensitive, template, tpm2b(nil), be32(0))
	resp, err := e.command(ctx, ccCreatePrimary, []uint32{primaryHandle}, params, 1, passwordSession(nil))
	if err != nil {
		return 0, nil, err
	}
	handle := resp.handles[0]
	if err := e.trackContext(handle, 0x80); err != nil {
		_, _ = e.command(ctx, ccFlushContext, []uint32{handle}, nil, 0)
		return 0, nil, err
	}
	pubBytes, err := resp.params.b2(maxCommandSize)
	if err != nil {
		e.flushHandle(ctx, handle)
		return 0, nil, err
	}
	return handle, tpm2b(pubBytes), nil
}

// buildCertChain 构造 EK 证书链：叶证书、NV 中间证书/本机 CA 存储、逐级签发校验。
func (e *Engine) buildCertChain(ctx context.Context, leaf *x509.Certificate) []string {
	chain := []string{base64.StdEncoding.EncodeToString(leaf.Raw)}
	var intermediate []*x509.Certificate

	selfIssued := bytes.Equal(leaf.RawIssuer, leaf.RawSubject)
	selfSigned := selfIssued && leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) == nil
	if !selfIssued || !selfSigned {
		var blob []byte
		for idx := uint32(0x01c00100); idx < 0x01c00104; idx++ {
			der, err := e.readNVCert(ctx, idx)
			if err != nil {
				break
			}
			blob = append(blob, der...)
		}
		intermediate = append(intermediate, parseDERCertificates(blob)...)
	}
	if list, err := e.tr.CertificateChain(ctx, chain[0]); err == nil && len(list) <= maxChainCerts {
		for i := 0; i < len(list) && i < maxChainCerts-1; i++ {
			der, err := decodeBase64Exact(list[i], maxCertSize)
			if err != nil {
				continue
			}
			cert, err := x509.ParseCertificate(der)
			if err != nil {
				continue
			}
			intermediate = append(intermediate, cert)
		}
	}

	cur := leaf
	for depth := 1; depth < maxChainCerts; depth++ {
		var issuer *x509.Certificate
		for _, cand := range intermediate {
			if !cand.IsCA || containsBase64(chain, cand.Raw) {
				continue
			}
			if issuedBy(cur, cand) {
				issuer = cand
				break
			}
		}
		if issuer == nil {
			break
		}
		chain = append(chain, base64.StdEncoding.EncodeToString(issuer.Raw))
		cur = issuer
	}
	return chain
}

func containsBase64(list []string, der []byte) bool {
	want := base64.StdEncoding.EncodeToString(der)
	for _, s := range list {
		if s == want {
			return true
		}
	}
	return false
}

// issuedBy 判断 child 是否由 parent 签发（名称、AKI/SKI 与签名）。
func issuedBy(child, parent *x509.Certificate) bool {
	if !bytes.Equal(child.RawIssuer, parent.RawSubject) {
		return false
	}
	if len(child.AuthorityKeyId) > 0 && len(parent.SubjectKeyId) > 0 && !bytes.Equal(child.AuthorityKeyId, parent.SubjectKeyId) {
		return false
	}
	return parent.CheckSignature(child.SignatureAlgorithm, child.RawTBSCertificate, child.Signature) == nil
}

// parseDERCertificates 解析拼接的 DER 证书（如 NV 中间证书索引内容），最多 7 张。
func parseDERCertificates(blob []byte) []*x509.Certificate {
	var certs []*x509.Certificate
	for offset := 0; offset+2 <= len(blob) && len(certs) < 7 && blob[offset] == 0x30; {
		length := int(blob[offset+1])
		header := 2
		if length&0x80 != 0 {
			n := length & 0x7f
			if n < 1 || n > 2 || offset+2+n > len(blob) {
				break
			}
			length = 0
			for i := 0; i < n; i++ {
				length = length<<8 | int(blob[offset+2+i])
			}
			header += n
		}
		end := offset + header + length
		if header+length > maxCertSize || end > len(blob) {
			break
		}
		cert, err := x509.ParseCertificate(blob[offset:end])
		if err != nil {
			break
		}
		certs = append(certs, cert)
		offset = end
	}
	return certs
}

// Exchange 向服务端交换 challenge/verify 消息，返回接口响应体。
// route 为 "challenge" 或 "verify"，body 为对应的 JSON 请求体。
type Exchange func(ctx context.Context, route string, body json.RawMessage) (json.RawMessage, error)

// Opener 打开一个 TPM 传输层（通常为 Open）。
type Opener func(ctx context.Context) (Transport, error)

// Run 执行完整的设备证明交换流程，返回值与官方 worker 的状态完全一致：
// "rsa"/"ecc" 表示验证成功；"unavailable"、"verification"、"activation_failed"、"invalid_proof" 表示不同阶段的失败。
func Run(ctx context.Context, open Opener, exchange Exchange) string {
	tr, err := open(ctx)
	if err != nil || tr == nil {
		return "unavailable"
	}
	engine, err := Attest(ctx, tr)
	if err != nil {
		return "unavailable"
	}
	defer engine.Close()

	enrollBody, err := json.Marshal(engine.Enrollment())
	if err != nil {
		return "unavailable"
	}
	challengeBody, err := exchange(ctx, "challenge", enrollBody)
	if err != nil {
		return "verification"
	}
	var challenge Challenge
	if err := json.Unmarshal(challengeBody, &challenge); err != nil {
		return "activation_failed"
	}
	proof, err := engine.Activate(ctx, challenge)
	if err != nil {
		return "activation_failed"
	}
	proofBody, err := json.Marshal(proof)
	if err != nil {
		return "activation_failed"
	}
	verifyBody, err := exchange(ctx, "verify", proofBody)
	if err != nil {
		return "verification"
	}
	var result struct {
		Verified  bool   `json:"verified"`
		Algorithm string `json:"algorithm"`
	}
	if err := json.Unmarshal(verifyBody, &result); err != nil {
		return "invalid_proof"
	}
	if !result.Verified || (result.Algorithm != "rsa" && result.Algorithm != "ecc") {
		return "invalid_proof"
	}
	return result.Algorithm
}
