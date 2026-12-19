//go:build go1.27 && !noscwkms

package scwkms

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"fmt"
	"testing"

	km "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/mldsa"
)

func TestSigner_SignatureAlgorithm_MLDSA(t *testing.T) {
	tests := []struct {
		algo    km.KeyAlgorithmAsymmetricSigning
		wantAlg x509.SignatureAlgorithm
	}{
		{km.KeyAlgorithmAsymmetricSigningMlDsa44, x509.MLDSA44},
		{km.KeyAlgorithmAsymmetricSigningMlDsa65, x509.MLDSA65},
		{km.KeyAlgorithmAsymmetricSigningMlDsa87, x509.MLDSA87},
	}

	for _, tc := range tests {
		t.Run(string(tc.algo), func(t *testing.T) {
			pemStr, _ := mldsaPublicKeyPEM(t, mldsa.MLDSA44(), "PUBLIC KEY")
			a := tc.algo
			client := &MockClient{
				getKey: func(req *km.GetKeyRequest, _ ...scw.RequestOption) (*km.Key, error) {
					return &km.Key{Usage: &km.KeyUsage{AsymmetricSigning: &a}}, nil
				},
				getPublicKey: func(req *km.GetPublicKeyRequest, _ ...scw.RequestOption) (*km.PublicKey, error) {
					return &km.PublicKey{Pem: pemStr}, nil
				},
			}
			signer, err := NewSigner(client, testKeyID, testRegion)
			require.NoError(t, err)
			assert.Equal(t, tc.wantAlg, signer.SignatureAlgorithm())
		})
	}
}

func TestSigner_Sign_MLDSA(t *testing.T) {
	priv, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	pub := priv.PublicKey()

	fakeSig := []byte("not-a-real-signature-but-thats-fine-for-this-mock")

	newSignerFor := func(t *testing.T, sign func(*km.SignRequest, ...scw.RequestOption) (*km.SignResponse, error)) *Signer {
		t.Helper()
		return &Signer{
			client:    &MockClient{sign: sign},
			keyID:     testKeyID,
			region:    testRegion,
			publicKey: pub,
			algorithm: x509.MLDSA44,
		}
	}

	t.Run("ok/short message", func(t *testing.T) {
		msg := []byte("a short message")
		wantMu, err := mldsa.MessageHash(pub, msg, nil)
		require.NoError(t, err)

		s := newSignerFor(t, func(req *km.SignRequest, _ ...scw.RequestOption) (*km.SignResponse, error) {
			assert.Nil(t, req.Digest)
			require.NotNil(t, req.ExternalMu)
			assert.Equal(t, wantMu[:], *req.ExternalMu)
			assert.Len(t, *req.ExternalMu, 64)
			return &km.SignResponse{Signature: fakeSig}, nil
		})

		got, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
		require.NoError(t, err)
		assert.Equal(t, fakeSig, got)
	})

	t.Run("ok/message larger than the 2048-byte digest cap", func(t *testing.T) {
		msg := make([]byte, 4096)
		for i := range msg {
			msg[i] = byte(i)
		}
		wantMu, err := mldsa.MessageHash(pub, msg, nil)
		require.NoError(t, err)

		s := newSignerFor(t, func(req *km.SignRequest, _ ...scw.RequestOption) (*km.SignResponse, error) {
			// mu is always 64 bytes, regardless of the message size.
			assert.Nil(t, req.Digest)
			require.NotNil(t, req.ExternalMu)
			assert.Equal(t, wantMu[:], *req.ExternalMu)
			assert.Len(t, *req.ExternalMu, 64)
			return &km.SignResponse{Signature: fakeSig}, nil
		})

		got, err := s.Sign(rand.Reader, msg, crypto.Hash(0))
		require.NoError(t, err)
		assert.Equal(t, fakeSig, got)
	})

	t.Run("ok/context changes mu", func(t *testing.T) {
		msg := []byte("same message")
		muNoCtx, err := mldsa.MessageHash(pub, msg, nil)
		require.NoError(t, err)
		muCtx, err := mldsa.MessageHash(pub, msg, &mldsa.Options{Context: "step-crypto"})
		require.NoError(t, err)
		assert.NotEqual(t, muNoCtx, muCtx)

		var gotDigest []byte
		s := newSignerFor(t, func(req *km.SignRequest, _ ...scw.RequestOption) (*km.SignResponse, error) {
			gotDigest = *req.ExternalMu
			return &km.SignResponse{Signature: fakeSig}, nil
		})

		_, err = s.Sign(rand.Reader, msg, &mldsa.Options{Context: "step-crypto"})
		require.NoError(t, err)
		assert.Equal(t, muCtx[:], gotDigest)
	})

	t.Run("ok/nil opts", func(t *testing.T) {
		msg := []byte("a message")
		wantMu, err := mldsa.MessageHash(pub, msg, nil)
		require.NoError(t, err)
		s := newSignerFor(t, func(req *km.SignRequest, _ ...scw.RequestOption) (*km.SignResponse, error) {
			assert.Equal(t, wantMu[:], *req.ExternalMu)
			return &km.SignResponse{Signature: fakeSig}, nil
		})
		_, err = s.Sign(rand.Reader, msg, nil)
		require.NoError(t, err)
	})

	t.Run("fail/context too long", func(t *testing.T) {
		s := newSignerFor(t, nil) // sign must not be called
		_, err := s.Sign(rand.Reader, []byte("msg"), &mldsa.Options{Context: string(make([]byte, 256))})
		assert.Error(t, err)
	})

	t.Run("fail/non-zero hash rejected for ML-DSA key", func(t *testing.T) {
		s := newSignerFor(t, nil) // sign must not be called
		_, err := s.Sign(rand.Reader, []byte("msg"), crypto.SHA256)
		assert.Error(t, err)
	})

	t.Run("fail/api error", func(t *testing.T) {
		s := newSignerFor(t, func(req *km.SignRequest, _ ...scw.RequestOption) (*km.SignResponse, error) {
			return nil, fmt.Errorf("api error")
		})
		_, err := s.Sign(rand.Reader, []byte("msg"), crypto.Hash(0))
		assert.Error(t, err)
	})
}
