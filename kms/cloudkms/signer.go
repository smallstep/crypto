//go:build !nocloudkms

package cloudkms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/x509"
	"io"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/pkg/errors"

	"go.step.sm/crypto/internal/utils/cryptoutil"
	"go.step.sm/crypto/pemutil"
)

// Signer implements a crypto.Signer using Google's Cloud KMS.
type Signer struct {
	client     KeyManagementClient
	signingKey string
	algorithm  x509.SignatureAlgorithm
	publicKey  crypto.PublicKey
}

// NewSigner creates a new crypto.Signer the given CloudKMS signing key.
func NewSigner(c KeyManagementClient, signingKey string) (*Signer, error) {
	// Make sure that the key exists.
	signer := &Signer{
		client:     c,
		signingKey: resourceName(signingKey),
	}
	if err := signer.preloadKey(); err != nil {
		return nil, err
	}

	return signer, nil
}

func (s *Signer) preloadKey() error {
	ctx, cancel := defaultContext()
	defer cancel()

	response, err := s.client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{
		Name: s.signingKey,
	})
	if err != nil {
		return errors.Wrap(err, "cloudKMS GetPublicKey failed")
	}
	s.algorithm = cryptoKeyVersionMapping[response.Algorithm]
	s.publicKey, err = pemutil.ParseKey([]byte(response.Pem))
	return err
}

// Public returns the public key of this signer or an error.
func (s *Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs digest with the private key stored in Google's Cloud KMS.
//
// For ECDSA P-256 and P-384 keys, a SHA-384 or SHA-512 digest longer than the
// hash of the key algorithm can also be signed, even though Cloud KMS only
// accepts that hash, e.g. SHA-384 for EC_SIGN_P384_SHA384. The resulting signature is a valid
// ECDSA signature with the longer hash. To use one in a certificate, set the
// signature algorithm explicitly, e.g. x509.ECDSAWithSHA512, because
// SignatureAlgorithm always returns the one of the key algorithm.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	digest, opts, err := cryptoutil.SignerOpts(s.Public(), digest, opts)
	if err != nil {
		return nil, errors.Wrap(err, "cloudKMS Sign failed")
	}
	digest, opts, err = truncateECDSADigest(s.Public(), digest, opts)
	if err != nil {
		return nil, errors.Wrap(err, "cloudKMS Sign failed")
	}

	req := &kmspb.AsymmetricSignRequest{
		Name:   s.signingKey,
		Digest: &kmspb.Digest{},
	}

	switch h := opts.HashFunc(); h {
	case crypto.SHA256:
		req.Digest.Digest = &kmspb.Digest_Sha256{
			Sha256: digest,
		}
	case crypto.SHA384:
		req.Digest.Digest = &kmspb.Digest_Sha384{
			Sha384: digest,
		}
	case crypto.SHA512:
		req.Digest.Digest = &kmspb.Digest_Sha512{
			Sha512: digest,
		}
	case crypto.Hash(0):
		req.Digest = nil
		req.Data = digest
	default:
		return nil, errors.Errorf("unsupported hash function %v", h)
	}

	ctx, cancel := defaultContext()
	defer cancel()

	response, err := s.client.AsymmetricSign(ctx, req)
	if err != nil {
		return nil, errors.Wrap(err, "cloudKMS AsymmetricSign failed")
	}

	return response.Signature, nil
}

// truncateECDSADigest maps a digest produced by a hash function that is longer
// than the native hash of an ECDSA P-256 or P-384 key to the native one. Cloud
// KMS requires the digest type to match the key algorithm, e.g. SHA-384 for
// EC_SIGN_P384_SHA384, but ECDSA only uses the leftmost bits of the digest up
// to the bit length of the curve order. So signing the truncated digest as the
// native hash results in a valid signature using the longer hash, e.g. an
// ECDSA P-384 with SHA-512 signature. It returns an error if the length of the
// digest does not match the size of the SHA-384 or SHA-512 hash.
func truncateECDSADigest(key crypto.PublicKey, digest []byte, opts crypto.SignerOpts) ([]byte, crypto.SignerOpts, error) {
	k, ok := key.(*ecdsa.PublicKey)
	if !ok {
		return digest, opts, nil
	}

	var native crypto.Hash
	switch k.Curve {
	case elliptic.P256():
		native = crypto.SHA256
	case elliptic.P384():
		native = crypto.SHA384
	default:
		return digest, opts, nil
	}

	switch h := opts.HashFunc(); h {
	case crypto.SHA384, crypto.SHA512:
		if len(digest) != h.Size() {
			return nil, nil, errors.Errorf("invalid digest length %d for %v, expected %d", len(digest), h, h.Size())
		}
		if h.Size() > native.Size() {
			return digest[:native.Size()], native, nil
		}
	}

	return digest, opts, nil
}

// SignatureAlgorithm returns the algorithm that must be specified in a
// certificate to sign. This is specially important to distinguish RSA and
// RSAPSS schemas.
//
// For ECDSA keys, it returns the algorithm of the key, e.g.
// x509.ECDSAWithSHA384 for a P-384 key, although Sign also supports signing
// with longer hashes. See Sign for details.
func (s *Signer) SignatureAlgorithm() x509.SignatureAlgorithm {
	return s.algorithm
}
