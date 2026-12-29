package direct

import (
	"context"

	"freecode-proxy/internal/tpm"
)

// openTPMTransport 打开 Windows TBS 传输；非 Windows 返回 tpm.ErrUnavailable。
func openTPMTransport() (tpm.Transport, error) {
	return tpm.Open(context.Background())
}

// tpmAttester 把 internal/tpm 的证明引擎适配成 direct 包使用的设备证明接口。
type tpmAttester struct {
	engine *tpm.Engine
}

func newTPMAttester(transport tpm.Transport) (*tpmAttester, error) {
	engine, err := tpm.Attest(context.Background(), transport)
	if err != nil {
		return nil, err
	}
	return &tpmAttester{engine: engine}, nil
}

func (a *tpmAttester) Enrollment() deviceEnrollment {
	e := a.engine.Enrollment()
	return deviceEnrollment{Kind: e.Kind, EKCertChain: e.EKCertChain, AKPublic: e.AKPublic}
}

func (a *tpmAttester) Activate(ch deviceChallenge) (deviceActivation, error) {
	proof, err := a.engine.Activate(context.Background(), tpm.Challenge{
		ChallengeID:     ch.ChallengeID,
		CredentialBlob:  ch.CredentialBlob,
		EncryptedSecret: ch.EncryptedSecret,
	})
	if err != nil {
		return deviceActivation{}, err
	}
	return deviceActivation{ChallengeID: proof.ChallengeID, Secret: proof.Secret}, nil
}

func (a *tpmAttester) Close() error {
	return a.engine.Close()
}
