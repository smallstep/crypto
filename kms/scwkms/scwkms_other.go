//go:build !go1.27 && !noscwkms

package scwkms

import (
	"crypto/x509"

	km "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"

	"go.step.sm/crypto/kms/apiv1"
)

// patchSignatureAlgorithmMapping is a no-op on Go versions older than 1.27,
// where ML-DSA (crypto/mldsa) is not available. See scwkms_go127.go.
func patchSignatureAlgorithmMapping(m map[apiv1.SignatureAlgorithm]any) map[apiv1.SignatureAlgorithm]any {
	return m
}

// patchScwKeyAlgorithmMapping is a no-op on Go versions older than 1.27. See
// patchSignatureAlgorithmMapping.
func patchScwKeyAlgorithmMapping(m map[km.KeyAlgorithmAsymmetricSigning]x509.SignatureAlgorithm) map[km.KeyAlgorithmAsymmetricSigning]x509.SignatureAlgorithm {
	return m
}
