//go:build cgo && !nopkcs11 && go1.27

package pkcs11

import (
	"github.com/eclipse-keypont/crypto11/v2"

	"go.step.sm/crypto/mldsa"
)

type P11WithMLDSA interface {
	GenerateMLDSAKeyPairWithAttributes(public, private crypto11.AttributeSet, params mldsa.Parameters) (crypto11.Signer, error)
}

func generateMLDSAKey(ctx P11, public, private crypto11.AttributeSet, params mldsa.Parameters) (crypto11.Signer, error) {
	return ctx.GenerateMLDSAKeyPairWithAttributes(public, private, params)
}
