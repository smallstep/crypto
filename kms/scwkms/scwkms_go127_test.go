//go:build go1.27 && !noscwkms

package scwkms

import (
	"encoding/pem"
	"testing"

	km "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/kms/apiv1"
	"go.step.sm/crypto/mldsa"
	"go.step.sm/crypto/pemutil"
)

// mldsaPublicKeyPEM generates a fresh ML-DSA key pair for the given
// parameters and returns its public key PEM-encoded with the given header
// (Scaleway uses the standard "PUBLIC KEY" header for ML-DSA keys), plus the
// parsed public key for comparison.
func mldsaPublicKeyPEM(t *testing.T, params mldsa.Parameters, headerType string) (string, *mldsa.PublicKey) {
	t.Helper()

	priv, err := mldsa.GenerateKey(params)
	require.NoError(t, err)
	pub := priv.PublicKey()

	block, err := pemutil.Serialize(pub)
	require.NoError(t, err)
	block.Type = headerType

	return string(pem.EncodeToMemory(block)), pub
}

func TestScalewayKMS_CreateKey_MLDSA(t *testing.T) {
	tests := []struct {
		name    string
		alg     apiv1.SignatureAlgorithm
		wantAlg km.KeyAlgorithmAsymmetricSigning
		params  mldsa.Parameters
	}{
		{"ML-DSA-44", apiv1.MLDSA44, km.KeyAlgorithmAsymmetricSigningMlDsa44, mldsa.MLDSA44()},
		{"ML-DSA-65", apiv1.MLDSA65, km.KeyAlgorithmAsymmetricSigningMlDsa65, mldsa.MLDSA65()},
		{"ML-DSA-87", apiv1.MLDSA87, km.KeyAlgorithmAsymmetricSigningMlDsa87, mldsa.MLDSA87()},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			pemStr, wantPub := mldsaPublicKeyPEM(t, tt.params, "PUBLIC KEY")

			client := &MockClient{
				createKey: func(req *km.CreateKeyRequest, _ ...scw.RequestOption) (*km.Key, error) {
					require.NotNil(t, req.Usage.AsymmetricSigning)
					assert.Equal(t, tt.wantAlg, *req.Usage.AsymmetricSigning)
					return &km.Key{ID: testKeyID, Region: testRegion}, nil
				},
				getPublicKey: func(req *km.GetPublicKeyRequest, _ ...scw.RequestOption) (*km.PublicKey, error) {
					return &km.PublicKey{Pem: pemStr}, nil
				},
			}

			k := &ScalewayKMS{client: client, region: testRegion}
			got, err := k.CreateKey(&apiv1.CreateKeyRequest{Name: "mldsa-key", SignatureAlgorithm: tt.alg})
			require.NoError(t, err)

			pub, ok := got.PublicKey.(*mldsa.PublicKey)
			require.True(t, ok, "expected *mldsa.PublicKey, got %T", got.PublicKey)
			assert.True(t, pub.Equal(wantPub))
		})
	}
}

func TestParsePublicKeyPEM_MLDSA(t *testing.T) {
	t.Run("standard header", func(t *testing.T) {
		pemStr, wantPub := mldsaPublicKeyPEM(t, mldsa.MLDSA44(), "PUBLIC KEY")
		got, err := parsePublicKeyPEM([]byte(pemStr))
		require.NoError(t, err)
		pub, ok := got.(*mldsa.PublicKey)
		require.True(t, ok)
		assert.True(t, pub.Equal(wantPub))
	})

	t.Run("unrelated unknown header still fails", func(t *testing.T) {
		block := &pem.Block{Type: "SOMETHING ELSE", Bytes: []byte("not a key")}
		_, err := parsePublicKeyPEM(pem.EncodeToMemory(block))
		assert.Error(t, err)
	})
}
