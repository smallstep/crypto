//go:build scwintegration

// Integration tests against the real Scaleway Key Manager API. They require
// SCW_ACCESS_KEY, SCW_SECRET_KEY and SCW_DEFAULT_PROJECT_ID (or an active
// `scw` CLI profile, optionally selected with SCW_CONFIG_PATH) and create and
// delete real keys, so they are only run with -tags scwintegration:
//
//	go test -tags scwintegration ./kms/scwkms/ -run Integration -v
//
// The ML-DSA tests in scwkms_integration_go127_test.go also require Go 1.27.
package scwkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"testing"
	"time"

	km "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/kms/apiv1"
	"go.step.sm/crypto/x509util"
)

// requireScalewayCredentials skips the test unless usable Scaleway
// credentials are available, either via SCW_ACCESS_KEY/SCW_SECRET_KEY/
// SCW_DEFAULT_PROJECT_ID (as New reads them, see scwkms.go) or via an active
// `scw` CLI profile (~/.config/scw/config.yaml) with a project ID configured.
func requireScalewayCredentials(t *testing.T) {
	t.Helper()

	if os.Getenv("SCW_ACCESS_KEY") != "" && os.Getenv("SCW_SECRET_KEY") != "" && os.Getenv("SCW_DEFAULT_PROJECT_ID") != "" {
		return
	}

	if cfg, err := scw.LoadConfig(); err == nil && cfg != nil {
		if profile, err := cfg.GetActiveProfile(); err == nil && profile != nil {
			if profile.AccessKey != nil && profile.SecretKey != nil && profile.DefaultProjectID != nil {
				return
			}
		}
	}

	t.Skip("skipping: no usable Scaleway credentials (set SCW_ACCESS_KEY/SCW_SECRET_KEY/SCW_DEFAULT_PROJECT_ID, or configure an active `scw` profile)")
}

// cleanupKey deletes the given key at the end of the test.
func cleanupKey(t *testing.T, k *ScalewayKMS, name string) {
	t.Helper()
	t.Cleanup(func() {
		assert.NoError(t, k.DeleteKey(&apiv1.DeleteKeyRequest{Name: name}), "failed to delete key %s", name)
	})
}

// selfSignedTemplate returns a CA certificate template for the given signer.
func selfSignedTemplate(cn string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
	}
}

func TestIntegration_Signer(t *testing.T) {
	requireScalewayCredentials(t)

	sha256Digest := func(b []byte) []byte { h := sha256.Sum256(b); return h[:] }
	sha384Digest := func(b []byte) []byte { h := sha512.Sum384(b); return h[:] }

	tests := []struct {
		name    string
		req     apiv1.CreateKeyRequest
		wantAlg x509.SignatureAlgorithm
		opts    crypto.SignerOpts
		digest  func([]byte) []byte
	}{
		{"EC P-256", apiv1.CreateKeyRequest{SignatureAlgorithm: apiv1.ECDSAWithSHA256}, x509.ECDSAWithSHA256, crypto.SHA256, sha256Digest},
		{"EC P-384", apiv1.CreateKeyRequest{SignatureAlgorithm: apiv1.ECDSAWithSHA384}, x509.ECDSAWithSHA384, crypto.SHA384, sha384Digest},
		{"RSA-PKCS1 2048", apiv1.CreateKeyRequest{SignatureAlgorithm: apiv1.SHA256WithRSA, Bits: 2048}, x509.SHA256WithRSA, crypto.SHA256, sha256Digest},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := New(context.Background(), apiv1.Options{})
			require.NoError(t, err)

			req := tt.req
			req.Name = "scwkms:name=scwkms-integration-test;unprotected=true"
			created, err := k.CreateKey(&req)
			require.NoError(t, err)
			cleanupKey(t, k, created.Name)

			// 1. The public key returned by CreateKey matches GetPublicKey.
			pub, err := k.GetPublicKey(&apiv1.GetPublicKeyRequest{Name: created.Name})
			require.NoError(t, err)
			assert.Equal(t, created.PublicKey, pub)

			// 2. CreateSigner + SignatureAlgorithm().
			cs, err := k.CreateSigner(&created.CreateSignerRequest)
			require.NoError(t, err)
			signer, ok := cs.(*Signer)
			require.True(t, ok)
			require.Equal(t, tt.wantAlg, signer.SignatureAlgorithm())

			// 3. Sign a digest and verify it with the public key.
			digest := tt.digest([]byte("a message signed by scwkms"))
			sig, err := signer.Sign(rand.Reader, digest, tt.opts)
			require.NoError(t, err)
			switch p := pub.(type) {
			case *ecdsa.PublicKey:
				assert.True(t, ecdsa.VerifyASN1(p, digest, sig), "invalid ECDSA signature")
			case *rsa.PublicKey:
				assert.NoError(t, rsa.VerifyPKCS1v15(p, tt.opts.HashFunc(), digest, sig))
			default:
				t.Fatalf("unexpected public key type %T", pub)
			}

			// 4. End-to-end X.509 issuance.
			template := selfSignedTemplate("scwkms integration test")
			template.SignatureAlgorithm = signer.SignatureAlgorithm()
			cert, err := x509util.CreateCertificate(template, template, pub, signer)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAlg, cert.SignatureAlgorithm)
			assert.NoError(t, cert.CheckSignatureFrom(cert))
		})
	}
}

// TestIntegration_Signer_RSAPSS checks that Scaleway RSA-PSS keys sign with
// the maximum salt length, and that signing an X.509 certificate, which
// requires a salt length equal to the hash length, fails with a clear error.
// If this test starts failing, Scaleway may have changed its salt length.
func TestIntegration_Signer_RSAPSS(t *testing.T) {
	requireScalewayCredentials(t)

	k, err := New(context.Background(), apiv1.Options{})
	require.NoError(t, err)

	created, err := k.CreateKey(&apiv1.CreateKeyRequest{
		Name:               "scwkms-integration-test",
		SignatureAlgorithm: apiv1.SHA256WithRSAPSS,
		Bits:               2048,
	})
	require.NoError(t, err)
	cleanupKey(t, k, created.Name)

	cs, err := k.CreateSigner(&created.CreateSignerRequest)
	require.NoError(t, err)
	require.Equal(t, x509.SHA256WithRSAPSS, cs.(*Signer).SignatureAlgorithm())
	pub := cs.Public().(*rsa.PublicKey)

	h := sha256.Sum256([]byte("a message signed by scwkms"))
	digest := h[:]
	maxSaltLength := pub.Size() - sha256.Size - 2

	for _, saltLength := range []int{rsa.PSSSaltLengthAuto, maxSaltLength} {
		sig, err := cs.Sign(rand.Reader, digest, &rsa.PSSOptions{Hash: crypto.SHA256, SaltLength: saltLength})
		require.NoError(t, err)
		assert.NoError(t, rsa.VerifyPSS(pub, crypto.SHA256, digest, sig, &rsa.PSSOptions{SaltLength: maxSaltLength}),
			"signature must use the maximum salt length")
	}

	template := selfSignedTemplate("scwkms integration test")
	template.SignatureAlgorithm = x509.SHA256WithRSAPSS
	_, err = x509util.CreateCertificate(template, template, pub, cs)
	assert.ErrorContains(t, err, "Scaleway always uses the maximum salt length")
}

func TestIntegration_Decrypter(t *testing.T) {
	requireScalewayCredentials(t)

	k, err := New(context.Background(), apiv1.Options{})
	require.NoError(t, err)

	// CreateKey only creates signing keys, so the encryption key is created
	// with the Scaleway client directly.
	name := "scwkms-integration-test"
	algo := km.KeyAlgorithmAsymmetricEncryptionRsaOaep2048Sha256
	key, err := k.client.CreateKey(&km.CreateKeyRequest{
		Region:      k.region,
		ProjectID:   k.projectID,
		Name:        &name,
		Usage:       &km.KeyUsage{AsymmetricEncryption: &algo},
		Unprotected: true,
	})
	require.NoError(t, err)
	cleanupKey(t, k, keyIDToURI(key.ID, key.Region))

	// Use the bare key ID to exercise the default region of New.
	d, err := k.CreateDecrypter(&apiv1.CreateDecrypterRequest{DecryptionKey: key.ID})
	require.NoError(t, err)
	pub, ok := d.Public().(*rsa.PublicKey)
	require.True(t, ok, "expected *rsa.PublicKey, got %T", d.Public())

	plaintext := []byte("a secret decrypted by scwkms")
	ciphertext, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pub, plaintext, nil)
	require.NoError(t, err)

	for _, opts := range []crypto.DecrypterOpts{nil, &rsa.OAEPOptions{Hash: crypto.SHA256, MGFHash: crypto.SHA256}} {
		got, err := d.Decrypt(rand.Reader, ciphertext, opts)
		require.NoError(t, err)
		assert.Equal(t, plaintext, got)
	}
}
