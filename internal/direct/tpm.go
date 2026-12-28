package direct

// TPM 2.0 device-attestation primitives used by the desktop protocol.
//
// This is a Go port of the behaviour in freecode's packaged
// local/device-tpm.mjs. It talks TPM2 commands directly through a small
// transport (Windows TBS in tpm_windows.go). The flow is:
//
//  1. locate an endorsement key whose certificate is available locally;
//  2. create a restricted ECDSA attestation key (AK) under the null hierarchy;
//  3. answer the service's credential-activation challenge using the EK and AK.
//
// The TPM never releases the EK private key or the AK auth value to the service.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"regexp"
	"runtime"
)

const (
	tpmSTNoSessions = 0x8001
	tpmSTSessions   = 0x8002

	tpmAlgRSA    = 0x0001
	tpmAlgSHA256 = 0x000B
	tpmAlgAES    = 0x0006
	tpmAlgNULL   = 0x0010
	tpmAlgECC    = 0x0023
	tpmAlgCFB    = 0x0043
	tpmAlgECDSA  = 0x0018

	tpmCCCreatePrimary      = 0x00000131
	tpmCCActivateCredential = 0x00000147
	tpmCCNVRead             = 0x0000014E
	tpmCCPolicySecret       = 0x00000151
	tpmCCFlushContext       = 0x00000165
	tpmCCNVReadPublic       = 0x00000169
	tpmCCReadPublic         = 0x00000173
	tpmCCStartAuthSession   = 0x00000176

	tpmRHNull        = 0x40000007
	tpmRSPassword    = 0x40000009
	tpmRHEndorsement = 0x4000000B

	tpmMaxCommand = 8192
	tpmMaxCertDER = 3072
	tpmMaxChain   = 4
)

// tpmTCGEKPolicyDigest is the well-known TCG EK policy digest embedded in the
// EK public templates used by the desktop client.
var tpmTCGEKPolicyDigest = []byte{
	0x83, 0x71, 0x97, 0x67, 0x44, 0x84, 0xb3, 0xf8,
	0x1a, 0x90, 0xcc, 0x8d, 0x46, 0xa5, 0xd7, 0x24,
	0xfd, 0x52, 0xd7, 0x6e, 0x06, 0x52, 0x0b, 0x64,
	0xf2, 0xa1, 0xda, 0x1b, 0x33, 0x14, 0x69, 0xaa,
}

var tpmChallengeIDRe = regexp.MustCompile(`^[A-Za-z0-9_.:-]{1,256}$`)

// tpmStatusError is a non-zero TPM response code or a malformed TPM response.
type tpmStatusError struct{ code uint32 }

func (e *tpmStatusError) Error() string {
	if e.code == 0 {
		return "invalid TPM response"
	}
	return fmt.Sprintf("TPM command failed (rc=0x%08x)", e.code)
}

func (e *tpmStatusError) authorizationDenied() bool {
	if e.code == 0 {
		return false
	}
	masked := e.code & 0xBF
	if masked == 0x8E || masked == 0xA2 {
		return true
	}
	switch e.code {
	case 2337, 293, 303:
		return true
	}
	return false
}

func tpmErrf(format string, args ...any) error {
	return fmt.Errorf("TPM: "+format, args...)
}

type tpmTransport interface {
	submit(command []byte) ([]byte, error)
	close() error
}

// tpmReader keeps a sticky error so the parsing code below can stay linear.
type tpmReader struct {
	b   []byte
	i   int
	err error
}

func newTPMReader(b []byte) *tpmReader { return &tpmReader{b: b} }

func (r *tpmReader) fail() {
	if r.err == nil {
		r.err = &tpmStatusError{}
	}
}

func (r *tpmReader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || r.i+n > len(r.b) {
		r.fail()
		return nil
	}
	v := r.b[r.i : r.i+n]
	r.i += n
	return v
}

func (r *tpmReader) u16() uint16 {
	v := r.take(2)
	if len(v) != 2 {
		return 0
	}
	return binary.BigEndian.Uint16(v)
}

func (r *tpmReader) u32() uint32 {
	v := r.take(4)
	if len(v) != 4 {
		return 0
	}
	return binary.BigEndian.Uint32(v)
}

func (r *tpmReader) b2(max int) []byte {
	n := int(r.u16())
	if r.err != nil {
		return nil
	}
	if n > max {
		r.fail()
		return nil
	}
	return r.take(n)
}

func (r *tpmReader) remaining() int { return len(r.b) - r.i }

func tpmBE16(v uint16) []byte {
	b := make([]byte, 2)
	binary.BigEndian.PutUint16(b, v)
	return b
}

func tpmBE32(v uint32) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, v)
	return b
}

func tpmCat(parts ...[]byte) []byte {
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

func tpm2b(v []byte) []byte {
	if len(v) > 0xFFFF {
		panic("TPM2B value too large")
	}
	return tpmCat(tpmBE16(uint16(len(v))), v)
}

// tpmAuth is a TPMS_AUTH_COMMAND: session handle, nonce, attributes, HMAC.
func tpmAuth(handle uint32, nonce []byte, attributes byte, hmac []byte) []byte {
	return tpmCat(tpmBE32(handle), tpm2b(nonce), []byte{attributes}, tpm2b(hmac))
}

func tpmPassword(auth []byte) []byte {
	return tpmAuth(tpmRSPassword, nil, 0, auth)
}

func tpmBuildCommand(cc uint32, handles []uint32, payload []byte, auths [][]byte) ([]byte, error) {
	var authArea []byte
	for _, a := range auths {
		authArea = append(authArea, a...)
	}
	body := make([]byte, 0, 64)
	for _, h := range handles {
		body = append(body, tpmBE32(h)...)
	}
	if len(auths) > 0 {
		body = append(body, tpmBE32(uint32(len(authArea)))...)
		body = append(body, authArea...)
	}
	body = append(body, payload...)
	size := 10 + len(body)
	if size > tpmMaxCommand {
		return nil, tpmErrf("command size %d exceeds %d", size, tpmMaxCommand)
	}
	tag := uint16(tpmSTNoSessions)
	if len(auths) > 0 {
		tag = tpmSTSessions
	}
	return tpmCat(tpmBE16(tag), tpmBE32(uint32(size)), tpmBE32(cc), body), nil
}

type tpmResponse struct {
	handles []uint32
	params  *tpmReader
}

func tpmParseResponse(resp []byte, wantHandles, authCount int) (*tpmResponse, error) {
	if len(resp) < 10 || len(resp) > tpmMaxCommand {
		return nil, &tpmStatusError{}
	}
	r := newTPMReader(resp)
	tag := r.u16()
	size := r.u32()
	rc := r.u32()
	if r.err != nil {
		return nil, r.err
	}
	if int(size) != len(resp) {
		return nil, &tpmStatusError{}
	}
	if rc != 0 {
		return nil, &tpmStatusError{code: rc}
	}
	wantTag := uint16(tpmSTNoSessions)
	if authCount > 0 {
		wantTag = tpmSTSessions
	}
	if tag != wantTag {
		return nil, &tpmStatusError{}
	}
	handles := make([]uint32, 0, wantHandles)
	for i := 0; i < wantHandles; i++ {
		handles = append(handles, r.u32())
	}
	var params []byte
	if authCount > 0 {
		paramSize := int(r.u32())
		if r.err != nil {
			return nil, r.err
		}
		params = r.take(paramSize)
	} else {
		params = r.take(r.remaining())
	}
	for i := 0; i < authCount; i++ {
		r.b2(64)
		r.take(1)
		r.b2(64)
	}
	if r.err != nil {
		return nil, r.err
	}
	if r.remaining() != 0 {
		return nil, &tpmStatusError{}
	}
	return &tpmResponse{handles: handles, params: newTPMReader(params)}, nil
}

// tpmEKTemplate builds the TPM2B_PUBLIC for the standard TCG EK templates.
func tpmEKTemplate(keyType uint16) []byte {
	sym := tpmCat(tpmBE16(tpmAlgAES), tpmBE16(128), tpmBE16(tpmAlgCFB), tpmBE16(tpmAlgNULL))
	var unique []byte
	if keyType == tpmAlgRSA {
		unique = tpmCat(tpmBE16(2048), tpmBE32(0), tpm2b(make([]byte, 256)))
	} else {
		unique = tpmCat(tpmBE16(3), tpmBE16(tpmAlgNULL), tpm2b(make([]byte, 32)), tpm2b(make([]byte, 32)))
	}
	inner := tpmCat(
		tpmBE16(keyType),
		tpmBE16(tpmAlgSHA256),
		tpmBE32(196786),
		tpm2b(tpmTCGEKPolicyDigest),
		sym,
		unique,
	)
	return tpm2b(inner)
}

// tpmAKTemplate builds a restricted, signing ECDSA P-256 attestation-key template.
func tpmAKTemplate(seed []byte) []byte {
	inner := tpmCat(
		tpmBE16(tpmAlgECC),
		tpmBE16(tpmAlgSHA256),
		tpmBE32(328818),
		tpm2b(nil),
		tpmBE16(tpmAlgNULL),
		tpmBE16(tpmAlgECDSA),
		tpmBE16(tpmAlgSHA256),
		tpmBE16(3),
		tpmBE16(tpmAlgNULL),
		tpm2b(seed),
		tpm2b(make([]byte, 32)),
	)
	return tpm2b(inner)
}

type tpmPublicKey struct {
	typ uint16
	rsa *rsa.PublicKey
	ecc *ecdsa.PublicKey
}

// tpmParsePublic parses the inner TPMT_PUBLIC bytes produced by ReadPublic or
// CreatePrimary and validates that they match the expected EK/AK templates.
func tpmParsePublic(inner []byte) (*tpmPublicKey, error) {
	r := newTPMReader(inner)
	typ := r.u16()
	if typ != tpmAlgRSA && typ != tpmAlgECC {
		return nil, &tpmStatusError{}
	}
	if r.u16() != tpmAlgSHA256 || r.u32() != 196786 {
		return nil, &tpmStatusError{}
	}
	if !bytes.Equal(r.b2(64), tpmTCGEKPolicyDigest) {
		return nil, &tpmStatusError{}
	}
	if r.u16() != tpmAlgAES || r.u16() != 128 || r.u16() != tpmAlgCFB || r.u16() != tpmAlgNULL {
		return nil, &tpmStatusError{}
	}
	out := &tpmPublicKey{typ: typ}
	if typ == tpmAlgRSA {
		if r.u16() != 2048 {
			return nil, &tpmStatusError{}
		}
		exp := r.u32()
		if exp == 0 {
			exp = 65537
		}
		mod := r.b2(256)
		if len(mod) != 256 || exp != 65537 {
			return nil, &tpmStatusError{}
		}
		out.rsa = &rsa.PublicKey{N: new(big.Int).SetBytes(mod), E: int(exp)}
	} else {
		if r.u16() != 3 || r.u16() != tpmAlgNULL {
			return nil, &tpmStatusError{}
		}
		x := r.b2(32)
		y := r.b2(32)
		if len(x) != 32 || len(y) != 32 {
			return nil, &tpmStatusError{}
		}
		curve := tpmP256Curve()
		out.ecc = &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(x),
			Y:     new(big.Int).SetBytes(y),
		}
	}
	if r.err != nil || r.remaining() != 0 {
		return nil, &tpmStatusError{}
	}
	return out, nil
}

// tpmValidateAKPublic mirrors the worker's strict check of the generated AK.
func tpmValidateAKPublic(inner []byte) error {
	r := newTPMReader(inner)
	if r.u16() != tpmAlgECC || r.u16() != tpmAlgSHA256 || r.u32() != 328818 {
		return &tpmStatusError{}
	}
	if len(r.b2(64)) != 0 {
		return &tpmStatusError{}
	}
	if r.u16() != tpmAlgNULL || r.u16() != tpmAlgECDSA || r.u16() != tpmAlgSHA256 {
		return &tpmStatusError{}
	}
	if r.u16() != 3 || r.u16() != tpmAlgNULL {
		return &tpmStatusError{}
	}
	if len(r.b2(32)) != 32 || len(r.b2(32)) != 32 {
		return &tpmStatusError{}
	}
	if r.err != nil || r.remaining() != 0 {
		return &tpmStatusError{}
	}
	return nil
}

func tpmPublicMatchesCert(pub *tpmPublicKey, cert *x509.Certificate) bool {
	switch certKey := cert.PublicKey.(type) {
	case *rsa.PublicKey:
		return pub.rsa != nil && certKey.E == pub.rsa.E && certKey.N.Cmp(pub.rsa.N) == 0
	case *ecdsa.PublicKey:
		return pub.ecc != nil && certKey.Curve == pub.ecc.Curve &&
			certKey.X.Cmp(pub.ecc.X) == 0 && certKey.Y.Cmp(pub.ecc.Y) == 0
	}
	return false
}

func tpmCertMatchesTemplate(cert *x509.Certificate, keyType uint16) bool {
	if keyType == tpmAlgRSA {
		_, ok := cert.PublicKey.(*rsa.PublicKey)
		return ok
	}
	pub, ok := cert.PublicKey.(*ecdsa.PublicKey)
	return ok && pub.Curve == tpmP256Curve()
}

func tpmRand(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("TPM: random source: %w", err)
	}
	return b, nil
}

func tpmZero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}

// tpmDecodeCredentialParam validates a base64-encoded TPM2B value used by the
// credential-activation challenge and returns the full decoded TPM2B (length
// prefix included).
func tpmDecodeCredentialParam(s string, maxBody int) ([]byte, error) {
	if s == "" || len(s) > ((maxBody+2+2)/3)*4 {
		return nil, tpmErrf("invalid base64 TPM2B parameter")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil || len(raw) == 0 || len(raw) > maxBody+2 || base64.StdEncoding.EncodeToString(raw) != s {
		return nil, tpmErrf("invalid base64 TPM2B parameter")
	}
	r := newTPMReader(raw)
	body := r.b2(maxBody)
	if len(body) == 0 || r.err != nil || r.remaining() != 0 {
		return nil, tpmErrf("invalid TPM2B parameter")
	}
	return raw, nil
}

// tpmAttester holds the TPM object handles and secrets for one attestation run.
type tpmAttester struct {
	transport  tpmTransport
	handles    map[uint32]bool
	order      []uint32
	akHandle   uint32
	ekHandle   uint32
	akAuth     []byte
	akPublic   []byte // inner TPMT_PUBLIC; wrapped with tpm2b for enrolment
	enrollment deviceEnrollment
	activated  bool
	closed     bool
}

// newTPMAttester opens the TPM and prepares an AK whose public area is bound to
// an EK certificate available on this machine.
func newTPMAttester(t tpmTransport) (a *tpmAttester, err error) {
	att := &tpmAttester{transport: t, handles: make(map[uint32]bool)}
	defer func() {
		if err != nil {
			_ = att.Close()
		}
	}()
	a = att

	type ekCandidate struct {
		keyType uint16
		index   uint32
		handle  uint32
	}
	candidates := []ekCandidate{
		{keyType: tpmAlgRSA, index: 0x01C00002, handle: 0x81010001},
		{keyType: tpmAlgECC, index: 0x01C0000A, handle: 0x81010002},
	}

	var psCerts []*x509.Certificate
	psLoaded := false
	loadPSCerts := func() []*x509.Certificate {
		if psLoaded {
			return psCerts
		}
		psLoaded = true
		raws, e := tpmPowerShellManufacturerCerts()
		if e != nil {
			return nil
		}
		for _, raw := range raws {
			if len(raw) > tpmMaxCertDER {
				continue
			}
			if c, e := x509.ParseCertificate(raw); e == nil {
				psCerts = append(psCerts, c)
			}
		}
		return psCerts
	}

	var selectedCert *x509.Certificate
	var selectedHandle uint32

	for _, cand := range candidates {
		var cert *x509.Certificate
		if der, e := a.nvRead(cand.index); e == nil {
			if c, e := x509.ParseCertificate(der); e == nil {
				cert = c
			}
		}
		if cert == nil {
			for _, c := range loadPSCerts() {
				if tpmCertMatchesTemplate(c, cand.keyType) {
					cert = c
					break
				}
			}
		}
		if cert == nil {
			continue
		}

		// Prefer an already provisioned persistent EK handle if its public key
		// matches the manufacturer certificate.
		if resp, e := a.exec(tpmCCReadPublic, []uint32{cand.handle}, nil, nil, 0); e == nil {
			inner := resp.params.b2(tpmMaxCommand)
			if resp.params.err == nil {
				if pub, e := tpmParsePublic(inner); e == nil && tpmPublicMatchesCert(pub, cert) {
					selectedCert, selectedHandle = cert, cand.handle
					break
				}
			}
		}

		// Otherwise create an EK primary under the endorsement hierarchy.
		handle, pubInner, e := a.createPrimary(tpmRHEndorsement, tpmEKTemplate(cand.keyType), nil)
		if e != nil {
			var te *tpmStatusError
			if errors.As(e, &te) && te.authorizationDenied() {
				return nil, e
			}
			continue
		}
		match := false
		if pub, e := tpmParsePublic(pubInner); e == nil && tpmPublicMatchesCert(pub, cert) {
			match = true
			selectedCert, selectedHandle = cert, handle
		}
		if !match {
			a.flush(handle)
		}
		if match {
			break
		}
	}
	if selectedCert == nil || selectedHandle == 0 {
		return nil, tpmErrf("no EK certificate/public key pair available")
	}

	chain := []string{base64.StdEncoding.EncodeToString(selectedCert.Raw)}
	var intermediates []*x509.Certificate
	selfIssued := bytes.Equal(selectedCert.RawIssuer, selectedCert.RawSubject)
	selfSigned := selfIssued && selectedCert.CheckSignature(selectedCert.SignatureAlgorithm, selectedCert.RawTBSCertificate, selectedCert.Signature) == nil
	if !selfSigned {
		var derBundle []byte
		for idx := uint32(0x01C00100); idx < 0x01C00104; idx++ {
			der, e := a.nvRead(idx)
			if e != nil {
				break
			}
			derBundle = append(derBundle, der...)
		}
		intermediates = append(intermediates, tpmParseDERBundle(derBundle, 7)...)
		if rawChain, e := tpmPowerShellCertificateChain(chain[0]); e == nil {
			for _, raw := range rawChain {
				if len(raw) == 0 || len(raw) > tpmMaxCertDER {
					continue
				}
				if c, e := x509.ParseCertificate(raw); e == nil {
					intermediates = append(intermediates, c)
				}
			}
		}
	}
	current := selectedCert
	for len(chain) < tpmMaxChain {
		var parent *x509.Certificate
		for _, cand := range intermediates {
			if !cand.IsCA {
				continue
			}
			dup := false
			candB64 := base64.StdEncoding.EncodeToString(cand.Raw)
			for _, have := range chain {
				if have == candB64 {
					dup = true
					break
				}
			}
			if dup || !bytes.Equal(current.RawIssuer, cand.RawSubject) {
				continue
			}
			if current.CheckSignatureFrom(cand) == nil {
				parent = cand
				break
			}
		}
		if parent == nil {
			break
		}
		chain = append(chain, base64.StdEncoding.EncodeToString(parent.Raw))
		current = parent
	}

	seed, e := tpmRand(32)
	if e != nil {
		return nil, e
	}
	auth, e := tpmRand(32)
	if e != nil {
		return nil, e
	}
	akHandle, akPub, e := a.createPrimary(tpmRHNull, tpmAKTemplate(seed), auth)
	tpmZero(seed)
	if e != nil {
		return nil, e
	}
	if e := tpmValidateAKPublic(akPub); e != nil {
		return nil, tpmErrf("generated AK public area is invalid: %v", e)
	}

	a.akHandle = akHandle
	a.ekHandle = selectedHandle
	a.akAuth = auth
	a.akPublic = akPub
	a.enrollment = deviceEnrollment{
		Kind:        "tpm2",
		EKCertChain: chain,
		AKPublic:    base64.StdEncoding.EncodeToString(tpm2b(akPub)),
	}
	return a, nil
}

// Enrollment returns the public TPM enrolment payload sent to the challenge endpoint.
func (a *tpmAttester) Enrollment() deviceEnrollment {
	out := a.enrollment
	out.EKCertChain = append([]string(nil), a.enrollment.EKCertChain...)
	return out
}

func (a *tpmAttester) track(handle uint32, allowedHi []byte) error {
	hi := byte(handle >> 24)
	ok := false
	for _, x := range allowedHi {
		if hi == x {
			ok = true
			break
		}
	}
	if !ok || a.handles[handle] || len(a.handles) >= tpmMaxChain {
		return &tpmStatusError{}
	}
	a.handles[handle] = true
	a.order = append(a.order, handle)
	return nil
}

func (a *tpmAttester) exec(cc uint32, handles []uint32, payload []byte, auths [][]byte, wantHandles int) (*tpmResponse, error) {
	if a.closed {
		return nil, &tpmStatusError{}
	}
	cmd, err := tpmBuildCommand(cc, handles, payload, auths)
	if err != nil {
		return nil, err
	}
	resp, err := a.transport.submit(cmd)
	if err != nil {
		return nil, err
	}
	return tpmParseResponse(resp, wantHandles, len(auths))
}

func (a *tpmAttester) flush(handle uint32) {
	if !a.handles[handle] {
		return
	}
	delete(a.handles, handle)
	for i, h := range a.order {
		if h == handle {
			a.order = append(a.order[:i], a.order[i+1:]...)
			break
		}
	}
	_, _ = a.exec(tpmCCFlushContext, []uint32{handle}, nil, nil, 0)
}

// Close flushes all policy/object contexts and releases the TBS context.
func (a *tpmAttester) Close() error {
	if a.closed {
		return nil
	}
	for i := len(a.order) - 1; i >= 0; i-- {
		h := a.order[i]
		if a.handles[h] {
			a.flush(h)
		}
	}
	a.closed = true
	tpmZero(a.akAuth)
	if a.transport != nil {
		return a.transport.close()
	}
	return nil
}

func (a *tpmAttester) createPrimary(primary uint32, inPublic []byte, sensitiveAuth []byte) (uint32, []byte, error) {
	sensitive := tpm2b(tpmCat(tpm2b(sensitiveAuth), tpm2b(nil)))
	payload := tpmCat(sensitive, inPublic, tpm2b(nil), tpmBE32(0))
	resp, err := a.exec(tpmCCCreatePrimary, []uint32{primary}, payload, [][]byte{tpmPassword(nil)}, 1)
	if err != nil {
		return 0, nil, err
	}
	handle := resp.handles[0]
	if err := a.track(handle, []byte{128}); err != nil {
		return 0, nil, err
	}
	inner := resp.params.b2(tpmMaxCommand)
	if resp.params.err != nil {
		return 0, nil, resp.params.err
	}
	return handle, inner, nil
}

func (a *tpmAttester) nvReadPublic(index uint32) (uint32, error) {
	resp, err := a.exec(tpmCCNVReadPublic, []uint32{index}, nil, nil, 0)
	if err != nil {
		return 0, err
	}
	inner := resp.params.b2(tpmMaxCommand)
	if resp.params.err != nil || len(inner) == 0 {
		return 0, &tpmStatusError{}
	}
	r := newTPMReader(inner)
	if r.u32() != index {
		return 0, &tpmStatusError{}
	}
	r.u16() // nameAlg
	attrs := r.u32()
	r.b2(64) // authPolicy
	dataSize := uint16(r.u16())
	if r.err != nil || r.remaining() != 0 || dataSize == 0 || int(dataSize) > tpmMaxCertDER ||
		(attrs&0x02040000) != 0x02040000 {
		return 0, &tpmStatusError{}
	}
	return uint32(dataSize), nil
}

func (a *tpmAttester) nvRead(index uint32) ([]byte, error) {
	size, err := a.nvReadPublic(index)
	if err != nil {
		return nil, err
	}
	var out []byte
	for offset := uint32(0); offset < size; {
		n := size - offset
		if n > 512 {
			n = 512
		}
		payload := tpmCat(tpmBE16(uint16(n)), tpmBE16(uint16(offset)))
		resp, err := a.exec(tpmCCNVRead, []uint32{index, index}, payload, [][]byte{tpmPassword(nil)}, 0)
		if err != nil {
			return nil, err
		}
		chunk := resp.params.b2(int(n))
		if len(chunk) == 0 || resp.params.err != nil || resp.params.remaining() != 0 {
			return nil, &tpmStatusError{}
		}
		out = append(out, chunk...)
		offset += uint32(len(chunk))
		if len(out) > tpmMaxCertDER {
			return nil, &tpmStatusError{}
		}
	}
	if len(out) == 0 || len(out) > tpmMaxCertDER {
		return nil, &tpmStatusError{}
	}
	return out, nil
}

// tpmParseDERBundle splits a concatenation of DER certificates as stored in
// the TPM's NV certificate chain indices.
func tpmParseDERBundle(bundle []byte, limit int) []*x509.Certificate {
	var out []*x509.Certificate
	for off := 0; off+2 <= len(bundle) && len(out) < limit && bundle[off] == 0x30; {
		length := int(bundle[off+1])
		header := 2
		if length&0x80 != 0 {
			n := length & 0x7F
			if n < 1 || n > 2 || off+2+n > len(bundle) {
				break
			}
			length = 0
			for i := 0; i < n; i++ {
				length = length<<8 | int(bundle[off+2+i])
			}
			header += n
		}
		end := off + header + length
		if header+length > tpmMaxCertDER || end > len(bundle) {
			break
		}
		cert, err := x509.ParseCertificate(bundle[off:end])
		if err != nil {
			break
		}
		out = append(out, cert)
		off = end
	}
	return out
}

// Activate decrypts the service's credential blob with TPM2_ActivateCredential.
// The returned secret is sent to the verify endpoint.
func (a *tpmAttester) Activate(ch deviceChallenge) (deviceActivation, error) {
	var out deviceActivation
	if a.closed || a.activated || a.akHandle == 0 || a.ekHandle == 0 {
		return out, tpmErrf("TPM attester is not available")
	}
	a.activated = true
	if !tpmChallengeIDRe.MatchString(ch.ChallengeID) {
		return out, tpmErrf("invalid challengeId")
	}
	credBlob, err := tpmDecodeCredentialParam(ch.CredentialBlob, 512)
	if err != nil {
		return out, err
	}
	encSecret, err := tpmDecodeCredentialParam(ch.EncryptedSecret, 512)
	if err != nil {
		return out, err
	}
	nonce, err := tpmRand(32)
	if err != nil {
		return out, err
	}
	// TPM2_StartAuthSession(NULL, NULL): a salted-free policy session.
	sessionPayload := tpmCat(tpm2b(nonce), tpm2b(nil), []byte{1}, tpmBE16(tpmAlgNULL), tpmBE16(tpmAlgSHA256))
	resp, err := a.exec(tpmCCStartAuthSession, []uint32{tpmRHNull, tpmRHNull}, sessionPayload, nil, 1)
	if err != nil {
		return out, err
	}
	session := resp.handles[0]
	if err := a.track(session, []byte{3}); err != nil {
		return out, err
	}
	defer a.flush(session)
	_ = resp.params.b2(64) // nonceTPM
	if resp.params.err != nil || resp.params.remaining() != 0 {
		return out, &tpmStatusError{}
	}

	// Satisfy the endorsement-hierarchy policy on the session.
	policyPayload := tpmCat(tpm2b(nil), tpm2b(nil), tpm2b(nil), tpmBE32(0))
	if _, err := a.exec(tpmCCPolicySecret, []uint32{tpmRHEndorsement, session}, policyPayload, [][]byte{tpmPassword(nil)}, 0); err != nil {
		return out, err
	}

	nonce2, err := tpmRand(32)
	if err != nil {
		return out, err
	}
	activatePayload := tpmCat(credBlob, encSecret)
	auths := [][]byte{
		tpmPassword(a.akAuth),
		tpmAuth(session, nonce2, 1, nil),
	}
	resp, err = a.exec(tpmCCActivateCredential, []uint32{a.akHandle, a.ekHandle}, activatePayload, auths, 0)
	if err != nil {
		return out, err
	}
	secret := resp.params.b2(32)
	if len(secret) != 32 || resp.params.err != nil || resp.params.remaining() != 0 {
		return out, &tpmStatusError{}
	}
	return deviceActivation{ChallengeID: ch.ChallengeID, Secret: base64.StdEncoding.EncodeToString(secret)}, nil
}

func tpmPlatformUnsupported() error {
	return fmt.Errorf("TPM device attestation is not supported on %s", runtime.GOOS)
}
