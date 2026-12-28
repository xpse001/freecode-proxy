//go:build !windows

package direct

import (
	"crypto/elliptic"
	"fmt"
)

func tpmP256Curve() elliptic.Curve { return elliptic.P256() }

func openTPMTransport() (tpmTransport, error) {
	return nil, tpmPlatformUnsupported()
}

func tpmPowerShellManufacturerCerts() ([][]byte, error) {
	return nil, fmt.Errorf("PowerShell TPM certificate lookup is only available on Windows")
}

func tpmPowerShellCertificateChain(string) ([][]byte, error) {
	return nil, fmt.Errorf("PowerShell certificate chain lookup is only available on Windows")
}
