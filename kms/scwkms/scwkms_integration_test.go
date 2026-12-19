//go:build go1.27 && scwintegration

// Integration tests against the real Scaleway Key Manager API. They require
// SCW_ACCESS_KEY, SCW_SECRET_KEY and SCW_DEFAULT_PROJECT_ID (or an active
// `scw` CLI profile) and create/delete real keys, so they are only run with
// -tags scwintegration:
//
//	go test -tags scwintegration ./kms/scwkms/ -run MLDSA -v
package scwkms

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/kms/apiv1"
	"go.step.sm/crypto/mldsa"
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

func TestIntegration_MLDSA(t *testing.T) {
	requireScalewayCredentials(t)

	tests := []struct {
		name    string
		alg     apiv1.SignatureAlgorithm
		wantAlg x509.SignatureAlgorithm
	}{
		{"ML-DSA-44", apiv1.MLDSA44, x509.MLDSA44},
		{"ML-DSA-65", apiv1.MLDSA65, x509.MLDSA65},
		{"ML-DSA-87", apiv1.MLDSA87, x509.MLDSA87},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			k, err := New(context.Background(), apiv1.Options{})
			require.NoError(t, err)

			created, err := k.CreateKey(&apiv1.CreateKeyRequest{
				Name:               "scwkms-mldsa-integration-test",
				SignatureAlgorithm: tt.alg,
			})
			require.NoError(t, err)
			t.Cleanup(func() {
				_ = k.DeleteKey(&apiv1.DeleteKeyRequest{Name: created.Name})
			})

			// 1. Public key comes back as a *mldsa.PublicKey with the right
			// parameters.
			pub, ok := created.PublicKey.(*mldsa.PublicKey)
			require.True(t, ok, "expected *mldsa.PublicKey, got %T", created.PublicKey)

			raw, err := k.GetPublicKey(&apiv1.GetPublicKeyRequest{Name: created.Name})
			require.NoError(t, err)
			assert.True(t, pub.Equal(raw))

			// 2. CreateSigner + SignatureAlgorithm().
			cs, err := k.CreateSigner(&created.CreateSignerRequest)
			require.NoError(t, err)
			signer, ok := cs.(*Signer)
			require.True(t, ok)
			require.Equal(t, tt.wantAlg, signer.SignatureAlgorithm())

			// 3. Sign a short message and a message larger than the 4096-byte
			// limit of the msg field; both must verify against the ORIGINAL
			// message, proving Scaleway signs the external_mu (FIPS 204)
			// without hashing it again.
			short := []byte("a short message signed by scwkms")
			long := make([]byte, 4096)
			_, _ = rand.Read(long)

			for _, msg := range [][]byte{short, long} {
				sig, err := signer.Sign(rand.Reader, msg, crypto.Hash(0))
				require.NoError(t, err)
				assert.NoError(t, mldsa.Verify(pub, msg, sig, nil),
					"signature must verify against the original message: Scaleway is not doing external-mu signing as expected")
			}

			// 4. End-to-end X.509 issuance: a self-signed certificate signed
			// through this KMS must verify with the standard library.
			template := &x509.Certificate{
				SerialNumber:          big.NewInt(1),
				Subject:               pkix.Name{CommonName: "scwkms mldsa integration test"},
				NotBefore:             time.Now().Add(-time.Hour),
				NotAfter:              time.Now().Add(time.Hour),
				IsCA:                  true,
				BasicConstraintsValid: true,
			}
			cert, err := x509util.CreateCertificate(template, template, pub, signer)
			require.NoError(t, err)
			assert.Equal(t, tt.wantAlg, cert.SignatureAlgorithm)
			assert.NoError(t, cert.CheckSignatureFrom(cert))
		})
	}
}
