//go:build !go1.27 && !noscwkms

package scwkms

import (
	"testing"

	"github.com/stretchr/testify/assert"

	"go.step.sm/crypto/kms/apiv1"
)

// On Go versions older than 1.27, crypto/mldsa is unavailable, so
// signatureAlgorithmMapping is left unpatched and ML-DSA key creation must
// fail cleanly rather than attempt to create a key it can never parse the
// public key of.
func TestScalewayKMS_CreateKey_MLDSA_unsupported(t *testing.T) {
	for _, alg := range []apiv1.SignatureAlgorithm{apiv1.MLDSA44, apiv1.MLDSA65, apiv1.MLDSA87} {
		t.Run(alg.String(), func(t *testing.T) {
			k := &ScalewayKMS{client: &MockClient{}, region: testRegion}
			_, err := k.CreateKey(&apiv1.CreateKeyRequest{Name: "k", SignatureAlgorithm: alg})
			assert.Error(t, err)
		})
	}
}
