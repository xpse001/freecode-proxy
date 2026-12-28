//go:build windows

package tpm

import (
	"bytes"
	"crypto/x509"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"syscall"
	"unsafe"
)

var (
	modCrypt32                    = syscall.NewLazyDLL("crypt32.dll")
	procCertOpenStore             = modCrypt32.NewProc("CertOpenStore")
	procCertEnumCertificatesStore = modCrypt32.NewProc("CertEnumCertificatesInStore")
	procCertCloseStore            = modCrypt32.NewProc("CertCloseStore")
)

const (
	certStoreProvSystemW        = 10
	certStoreReadonlyFlag       = 0x8000
	certSystemStoreCurrentUser  = 0x10000
	certSystemStoreLocalMachine = 0x20000
	tcgEKCertificateOID         = "2.23.133.8.1"
)

var tcgEKOID = asn1.ObjectIdentifier{2, 23, 133, 8, 1}

// certContext 对应 Windows CERT_CONTEXT。
type certContext struct {
	dwCertEncodingType uint32
	pbCertEncoded      *byte
	cbCertEncoded      uint32
	pCertInfo          uintptr
	hCertStore         uintptr
}

// enumerateStore 枚举系统证书存储（如 My、CA、Root）中的证书。
func enumerateStore(name string, location uint32) ([]*x509.Certificate, error) {
	namePtr, err := syscall.UTF16PtrFromString(name)
	if err != nil {
		return nil, err
	}
	handle, _, callErr := procCertOpenStore.Call(
		certStoreProvSystemW,
		0,
		0,
		uintptr(location|certStoreReadonlyFlag),
		uintptr(unsafe.Pointer(namePtr)),
	)
	if handle == 0 {
		return nil, callErr
	}
	defer procCertCloseStore.Call(handle, 0)

	var certs []*x509.Certificate
	var prev uintptr
	for {
		p, _, _ := procCertEnumCertificatesStore.Call(handle, prev)
		if p == 0 {
			break
		}
		prev = p
		ctx := *(**certContext)(unsafe.Pointer(&p))
		if ctx.pbCertEncoded == nil || ctx.cbCertEncoded == 0 || int(ctx.cbCertEncoded) > maxCertSize {
			continue
		}
		der := append([]byte(nil), unsafe.Slice(ctx.pbCertEncoded, int(ctx.cbCertEncoded))...)
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			continue
		}
		certs = append(certs, cert)
	}
	return certs, nil
}

// hasTCGEKU 判断证书是否带 TCG EK Certificate 扩展密钥用法（2.23.133.8.1）。
func hasTCGEKU(cert *x509.Certificate) bool {
	for _, oid := range cert.UnknownExtKeyUsage {
		if oid.Equal(tcgEKOID) {
			return true
		}
	}
	return false
}

// localEKCertificates 在本机证书存储中查找带 TCG EK EKU 的厂商证书，最多返回 4 张。
func localEKCertificates() ([]string, error) {
	stores := []struct {
		name string
		loc  uint32
	}{
		{"My", certSystemStoreLocalMachine},
		{"My", certSystemStoreCurrentUser},
		{"CA", certSystemStoreLocalMachine},
		{"CA", certSystemStoreCurrentUser},
		{"Root", certSystemStoreLocalMachine},
		{"Root", certSystemStoreCurrentUser},
	}
	var out []string
	seen := make(map[string]struct{})
	var firstErr error
	for _, st := range stores {
		certs, err := enumerateStore(st.name, st.loc)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		for _, cert := range certs {
			if !hasTCGEKU(cert) || len(cert.Raw) == 0 || len(cert.Raw) > maxCertSize {
				continue
			}
			encoded := base64.StdEncoding.EncodeToString(cert.Raw)
			if _, ok := seen[encoded]; ok {
				continue
			}
			seen[encoded] = struct{}{}
			out = append(out, encoded)
			if len(out) >= maxChainCerts {
				return out, nil
			}
		}
	}
	if len(out) == 0 && firstErr != nil {
		return nil, firstErr
	}
	return out, nil
}

// findStoreCert 在指定 CA 存储中查找 Subject 原始 DER 与 issuerRaw 完全一致的证书。
func findStoreCert(name string, location uint32, issuerRaw []byte) *x509.Certificate {
	certs, err := enumerateStore(name, location)
	if err != nil {
		return nil
	}
	for _, cert := range certs {
		if len(cert.Raw) <= maxCertSize && bytes.Equal(cert.RawSubject, issuerRaw) {
			return cert
		}
	}
	return nil
}

// localCertificateChain 对应官方实现扫描 Cert:\LocalMachine\CA 与 Cert:\CurrentUser\CA 的逻辑。
func localCertificateChain(derBase64 string) ([]string, error) {
	der, err := decodeBase64Exact(derBase64, maxCertSize)
	if err != nil {
		return nil, err
	}
	cur, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, errors.New("invalid certificate")
	}
	var out []string
	for i := 0; i < 3; i++ {
		issuerRaw := cur.RawIssuer
		if bytes.Equal(issuerRaw, cur.RawSubject) {
			break
		}
		next := findStoreCert("CA", certSystemStoreLocalMachine, issuerRaw)
		if next == nil {
			next = findStoreCert("CA", certSystemStoreCurrentUser, issuerRaw)
		}
		if next == nil {
			break
		}
		out = append(out, base64.StdEncoding.EncodeToString(next.Raw))
		cur = next
	}
	return out, nil
}
