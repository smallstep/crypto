//go:build go1.27 && !noscwkms

package scwkms

import (
	"crypto/x509"

	km "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"

	"go.step.sm/crypto/kms/apiv1"
)

// patchSignatureAlgorithmMapping adds the ML-DSA entries to
// signatureAlgorithmMapping. ML-DSA requires Go 1.27 (crypto/mldsa), so this
// is only wired in on Go 1.27 and later; see scwkms_other.go for the no-op
// used on older toolchains.
func patchSignatureAlgorithmMapping(m map[apiv1.SignatureAlgorithm]any) map[apiv1.SignatureAlgorithm]any {
	m[apiv1.MLDSA44] = km.KeyAlgorithmAsymmetricSigningMlDsa44
	m[apiv1.MLDSA65] = km.KeyAlgorithmAsymmetricSigningMlDsa65
	m[apiv1.MLDSA87] = km.KeyAlgorithmAsymmetricSigningMlDsa87
	return m
}

// patchScwKeyAlgorithmMapping adds the ML-DSA entries to
// scwKeyAlgorithmMapping. See patchSignatureAlgorithmMapping.
func patchScwKeyAlgorithmMapping(m map[km.KeyAlgorithmAsymmetricSigning]x509.SignatureAlgorithm) map[km.KeyAlgorithmAsymmetricSigning]x509.SignatureAlgorithm {
	m[km.KeyAlgorithmAsymmetricSigningMlDsa44] = x509.MLDSA44
	m[km.KeyAlgorithmAsymmetricSigningMlDsa65] = x509.MLDSA65
	m[km.KeyAlgorithmAsymmetricSigningMlDsa87] = x509.MLDSA87
	return m
}
