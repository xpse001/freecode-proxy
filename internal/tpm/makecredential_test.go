package tpm

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"testing"
)

// pad32 把 P-256 坐标补齐为 32 字节大端。
func pad32(v *big.Int) []byte {
	out := make([]byte, 32)
	v.FillBytes(out)
	return out
}

// kdfa 实现 TPM 2.0 的 KDFa（SHA-256）。label 自动补结尾 0x00。
func kdfa(key []byte, label string, contextU, contextV []byte, bits int) []byte {
	labelBytes := append([]byte(label), 0)
	bytes := bits / 8
	var out []byte
	for counter := uint32(1); len(out) < bytes; counter++ {
		mac := hmac.New(sha256.New, key)
		mac.Write(be32(counter))
		mac.Write(labelBytes)
		mac.Write(contextU)
		mac.Write(contextV)
		mac.Write(be32(uint32(bits)))
		out = append(out, mac.Sum(nil)...)
	}
	return out[:bytes]
}

// kdfe 实现 TPM 2.0 的 KDFe（SHA-256）。label 自动补结尾 0x00。
func kdfe(z []byte, label string, partyU, partyV []byte, bytes int) []byte {
	labelBytes := append([]byte(label), 0)
	var out []byte
	for counter := uint32(1); len(out) < bytes; counter++ {
		h := sha256.New()
		h.Write(be32(counter))
		h.Write(z)
		h.Write(labelBytes)
		h.Write(partyU)
		h.Write(partyV)
		out = append(out, h.Sum(nil)...)
	}
	return out[:bytes]
}

// aesCFBEncrypt 以 0 作为 IV 做 AES-128-CFB 加密（无填充，与 TPM/OpenSSL 一致）。
func aesCFBEncrypt(key, plain []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	out := make([]byte, len(plain))
	cipher.NewCFBEncrypter(block, make([]byte, aes.BlockSize)).XORKeyStream(out, plain)
	return out, nil
}

// makeCredential 在 TPM 之外模拟服务端生成 ActivateCredential 挑战。
// 算法对应 TPM 2.0 Part 1 的 MakeCredential（与 tpm2-tools 的 tpm2_makecredential 一致）。
func makeCredential(enrollment Enrollment, credential []byte) (Challenge, error) {
	akPub, err := base64.StdEncoding.DecodeString(enrollment.AKPublic)
	if err != nil {
		return Challenge{}, err
	}
	akName, err := publicName(akPub)
	if err != nil {
		return Challenge{}, err
	}
	leafDER, err := base64.StdEncoding.DecodeString(enrollment.EKCertChain[0])
	if err != nil {
		return Challenge{}, err
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return Challenge{}, err
	}
	seed := make([]byte, 32)
	if _, err := rand.Read(seed); err != nil {
		return Challenge{}, err
	}

	var encryptedSecret []byte
	switch ek := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		ct, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, ek, seed, []byte("IDENTITY\x00"))
		if err != nil {
			return Challenge{}, err
		}
		encryptedSecret = tpm2b(ct)
	case *ecdsa.PublicKey:
		ephemeral, err := ecdh.P256().GenerateKey(rand.Reader)
		if err != nil {
			return Challenge{}, err
		}
		ephPub := ephemeral.PublicKey().Bytes() // 0x04 || x(32) || y(32)
		x, y := ephPub[1:33], ephPub[33:65]
		ekX, ekY := pad32(ek.X), pad32(ek.Y)
		remote, err := ecdh.P256().NewPublicKey(concat([]byte{4}, ekX, ekY))
		if err != nil {
			return Challenge{}, err
		}
		z, err := ephemeral.ECDH(remote)
		if err != nil {
			return Challenge{}, err
		}
		seed = kdfe(z, "IDENTITY", x, ekX, 32)
		// TPM2B_ENCRYPTED_SECRET 内是 TPM2B(TPMS_ECC_POINT{x, y})。
		encryptedSecret = tpm2b(concat(tpm2b(x), tpm2b(y)))
	default:
		return Challenge{}, &ResponseError{}
	}

	hmacKey := kdfa(seed, "INTEGRITY", nil, nil, 256)
	encKey := kdfa(seed, "STORAGE", akName, nil, 128)
	inner := concat(be16(uint16(len(credential))), credential)
	encSensitive, err := aesCFBEncrypt(encKey, inner)
	if err != nil {
		return Challenge{}, err
	}
	mac := hmac.New(sha256.New, hmacKey)
	mac.Write(encSensitive)
	mac.Write(akName)
	outerHMAC := mac.Sum(nil)
	idObject := concat(be16(uint16(len(outerHMAC))), outerHMAC, encSensitive)
	credentialBlob := tpm2b(idObject)

	return Challenge{
		ChallengeID:     "test-flow",
		CredentialBlob:  base64.StdEncoding.EncodeToString(credentialBlob),
		EncryptedSecret: base64.StdEncoding.EncodeToString(encryptedSecret),
	}, nil
}

// ekAlgorithm 根据 EK 叶证书公钥类型返回服务端使用的算法名。
func ekAlgorithm(enrollment Enrollment) (string, error) {
	leafDER, err := base64.StdEncoding.DecodeString(enrollment.EKCertChain[0])
	if err != nil {
		return "", err
	}
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return "", err
	}
	switch leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		return "rsa", nil
	case *ecdsa.PublicKey:
		return "ecc", nil
	default:
		return "", &ResponseError{}
	}
}

// newTestExchange 返回一个本地模拟服务端的交换回调，并记录期望的秘密。
func newTestExchange(t *testing.T) Exchange {
	t.Helper()
	var wantSecret string
	var algorithm string
	return func(_ context.Context, route string, body json.RawMessage) (json.RawMessage, error) {
		switch route {
		case "challenge":
			var enrollment Enrollment
			if err := json.Unmarshal(body, &enrollment); err != nil {
				return nil, err
			}
			credential := make([]byte, 32)
			if _, err := rand.Read(credential); err != nil {
				return nil, err
			}
			challenge, err := makeCredential(enrollment, credential)
			if err != nil {
				t.Logf("makeCredential failed: %v", err)
				return nil, err
			}
			wantSecret = base64.StdEncoding.EncodeToString(credential)
			algorithm, err = ekAlgorithm(enrollment)
			if err != nil {
				return nil, err
			}
			return json.Marshal(challenge)
		case "verify":
			var proof Proof
			if err := json.Unmarshal(body, &proof); err != nil {
				return nil, err
			}
			verified := proof.ChallengeID == "test-flow" && proof.Secret == wantSecret
			if !verified {
				t.Errorf("proof secret mismatch: got %q want %q", proof.Secret, wantSecret)
			}
			return json.Marshal(map[string]any{"verified": verified, "algorithm": algorithm})
		default:
			return nil, &ResponseError{}
		}
	}
}
