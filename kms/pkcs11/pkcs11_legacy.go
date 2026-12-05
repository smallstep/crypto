//go:build !go1.27

package pkcs11

import (
	"github.com/eclipse-keypont/crypto11/v2"
	"github.com/pkg/errors"

	"go.step.sm/crypto/mldsa"
)

type P11WithMLDSA interface {
}

func generateMLDSAKey(ctx P11, public, private crypto11.AttributeSet, params mldsa.Parameters) (crypto11.Signer, error) {
	return nil, errors.New("mldsa is not supported")
}
