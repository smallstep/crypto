//go:build !noscwkms

package scwkms

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"math/big"

	km "github.com/scaleway/scaleway-sdk-go/api/key_manager/v1alpha1"
	"github.com/scaleway/scaleway-sdk-go/scw"
	"golang.org/x/crypto/cryptobyte"
	cryptobyteasn1 "golang.org/x/crypto/cryptobyte/asn1"

	"go.step.sm/crypto/internal/utils/cryptoutil"
	"go.step.sm/crypto/mldsa"
)

// scwKeyAlgorithmMapping maps a Scaleway asymmetric signing algorithm to the
// corresponding x509.SignatureAlgorithm. This reverse mapping is used by the
// Signer to expose the correct SignatureAlgorithm() value — critical for
// distinguishing RSA-PKCS1 from RSA-PSS when signing certificates.
// ML-DSA-44/65/87 are added by patchScwKeyAlgorithmMapping on Go 1.27+.
var scwKeyAlgorithmMapping = patchScwKeyAlgorithmMapping(map[km.KeyAlgorithmAsymmetricSigning]x509.SignatureAlgorithm{
	km.KeyAlgorithmAsymmetricSigningEcP256Sha256:        x509.ECDSAWithSHA256,
	km.KeyAlgorithmAsymmetricSigningEcP384Sha384:        x509.ECDSAWithSHA384,
	km.KeyAlgorithmAsymmetricSigningRsaPkcs1_2048Sha256: x509.SHA256WithRSA,
	km.KeyAlgorithmAsymmetricSigningRsaPkcs1_3072Sha256: x509.SHA256WithRSA,
	km.KeyAlgorithmAsymmetricSigningRsaPkcs1_4096Sha256: x509.SHA256WithRSA,
	km.KeyAlgorithmAsymmetricSigningRsaPss2048Sha256:    x509.SHA256WithRSAPSS,
	km.KeyAlgorithmAsymmetricSigningRsaPss3072Sha256:    x509.SHA256WithRSAPSS,
	km.KeyAlgorithmAsymmetricSigningRsaPss4096Sha256:    x509.SHA256WithRSAPSS,
})

// Signer implements a crypto.Signer using Scaleway Key Manager.
type Signer struct {
	client    KeyManagementClient
	keyID     string
	region    scw.Region
	algorithm x509.SignatureAlgorithm
	publicKey crypto.PublicKey
}

// NewSigner creates a new Signer for the given Scaleway signing key. If the
// signing key does not specify a region, defaultRegion is used.
func NewSigner(client KeyManagementClient, signingKey string, defaultRegion scw.Region) (*Signer, error) {
	keyID, region := parseKeyName(signingKey, defaultRegion)

	signer := &Signer{
		client: client,
		keyID:  keyID,
		region: region,
	}
	if err := signer.preloadKey(); err != nil {
		return nil, err
	}

	return signer, nil
}

// preloadKey fetches both the key metadata (for algorithm) and the public key
// (for the PEM). Two calls are necessary: GetKey provides the algorithm/usage
// required to distinguish RSA-PKCS1 from RSA-PSS; GetPublicKey provides the
// raw PEM bytes.
func (s *Signer) preloadKey() error {
	// GetKey → algorithm
	key, err := s.client.GetKey(&km.GetKeyRequest{
		Region: s.region,
		KeyID:  s.keyID,
	})
	if err != nil {
		return fmt.Errorf("scwkms GetKey failed: %w", err)
	}

	if key.Usage != nil && key.Usage.AsymmetricSigning != nil {
		if alg, ok := scwKeyAlgorithmMapping[*key.Usage.AsymmetricSigning]; ok {
			s.algorithm = alg
		}
		// Unknown algorithm → x509.UnknownSignatureAlgorithm (zero value), which is fine.
	}

	// GetPublicKey → PEM
	pubKeyResp, err := s.client.GetPublicKey(&km.GetPublicKeyRequest{
		Region: s.region,
		KeyID:  s.keyID,
	})
	if err != nil {
		return fmt.Errorf("scwkms GetPublicKey failed: %w", err)
	}

	s.publicKey, err = parsePublicKeyPEM([]byte(pubKeyResp.Pem))
	return err
}

// Public returns the public key of this signer.
func (s *Signer) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the given digest using the Scaleway Key Manager signing API.
//
// Scaleway uses digest-only signing (the digest is sent directly), and each key
// is bound to a single hash function, so the hash in opts must match the one
// of the key algorithm. RSA-PSS keys require *rsa.PSSOptions, and RSA-PKCS1
// keys must not use them.
//
// Scaleway RSA-PSS keys always sign with the maximum salt length, so only
// rsa.PSSSaltLengthAuto, or the explicit maximum length, is accepted. In
// particular, these keys cannot sign X.509 certificates or TLS handshakes, which
// require a salt length equal to the hash length.
//
// ECDSA signatures returned by Scaleway are defensively normalised to ASN.1 DER
// format because some KMS providers return raw IEEE P-1363 (r‖s) encoding.
// Go's x509 verifiers require DER.
//
// ML-DSA does not pre-hash: the standard library's x509/crypto.SignMessage
// path calls Sign with the full message and opts.HashFunc() == 0. The FIPS 204
// external µ (a 64-byte SHAKE256-based message representative) is computed
// locally with mldsa.MessageHash and sent in the external_mu field of the
// Scaleway Sign API, so messages of any size can be signed. This produces
// standard ML-DSA signatures, verifiable with mldsa.Verify(pub, message, sig,
// opts) and by any X.509 verifier.
//
// The digest field must not be used for ML-DSA keys: Scaleway treats it as a
// message and hashes it again, producing signatures that do not verify against
// the original message.
//
// TODO: Remove the raw→DER normalisation once Scaleway's wire format is
// confirmed via a live integration test.
func (s *Signer) Sign(_ io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	var req *km.SignRequest
	if pub, ok := s.publicKey.(*mldsa.PublicKey); ok {
		mu, err := mldsaExternalMu(pub, digest, opts)
		if err != nil {
			return nil, err
		}
		req = &km.SignRequest{ExternalMu: &mu}
	} else {
		var err error
		digest, opts, err = cryptoutil.SignerOpts(s.publicKey, digest, opts)
		if err != nil {
			return nil, fmt.Errorf("scwkms Sign: %w", err)
		}
		if err := s.validateSignerOpts(digest, opts); err != nil {
			return nil, err
		}
		req = &km.SignRequest{Digest: &digest}
	}
	req.Region = s.region
	req.KeyID = s.keyID

	response, err := s.client.Sign(req)
	if err != nil {
		return nil, fmt.Errorf("scwkms Sign failed: %w", err)
	}

	sig := response.Signature

	// Normalise ECDSA signatures to ASN.1 DER if the key is an ECDSA key.
	if ecKey, ok := s.publicKey.(*ecdsa.PublicKey); ok {
		sig, err = normalizeECDSASignature(sig, ecKey)
		if err != nil {
			return nil, fmt.Errorf("scwkms Sign: signature normalisation failed: %w", err)
		}
	}

	return sig, nil
}

// mldsaExternalMu returns the FIPS 204 external µ for the given message. opts
// may be nil, crypto.Hash(0), or an *mldsa.Options to set a context; pre-hashed
// (HashML-DSA) messages are not supported.
func mldsaExternalMu(pub *mldsa.PublicKey, message []byte, opts crypto.SignerOpts) ([]byte, error) {
	var mldsaOpts *mldsa.Options
	if opts != nil {
		if h := opts.HashFunc(); h != crypto.Hash(0) {
			return nil, fmt.Errorf("scwkms Sign: unsupported hash function %v for an ML-DSA key", h)
		}
		mldsaOpts, _ = opts.(*mldsa.Options) // nil is handled by MessageHash
	}
	mu, err := mldsa.MessageHash(pub, message, mldsaOpts)
	if err != nil {
		return nil, fmt.Errorf("scwkms Sign: %w", err)
	}
	return mu[:], nil
}

// validateSignerOpts checks that the hash function and padding scheme in opts,
// and the digest length, match the algorithm of the Scaleway key.
func (s *Signer) validateSignerOpts(digest []byte, opts crypto.SignerOpts) error {
	var (
		wantHash crypto.Hash
		wantPSS  bool
	)
	switch s.algorithm {
	case x509.ECDSAWithSHA256, x509.SHA256WithRSA:
		wantHash = crypto.SHA256
	case x509.ECDSAWithSHA384:
		wantHash = crypto.SHA384
	case x509.SHA256WithRSAPSS:
		wantHash, wantPSS = crypto.SHA256, true
	default:
		return fmt.Errorf("scwkms Sign: unsupported key algorithm %v", s.algorithm)
	}

	if h := opts.HashFunc(); h != wantHash {
		return fmt.Errorf("scwkms Sign: unsupported hash function %v for key algorithm %v, expected %v", h, s.algorithm, wantHash)
	}
	pssOpts, isPSS := opts.(*rsa.PSSOptions)
	if isPSS != wantPSS {
		if wantPSS {
			return fmt.Errorf("scwkms Sign: key algorithm %v requires *rsa.PSSOptions", s.algorithm)
		}
		return fmt.Errorf("scwkms Sign: key algorithm %v does not support RSA-PSS", s.algorithm)
	}
	if isPSS {
		if err := validatePSSSaltLength(s.publicKey, wantHash, pssOpts); err != nil {
			return err
		}
	}
	if len(digest) != wantHash.Size() {
		return fmt.Errorf("scwkms Sign: invalid digest length %d, expected %d", len(digest), wantHash.Size())
	}
	return nil
}

// validatePSSSaltLength checks that the requested RSA-PSS salt length matches
// the one used by Scaleway, which always signs with the maximum salt length:
// the key size in bytes minus the hash size minus 2.
func validatePSSSaltLength(pub crypto.PublicKey, h crypto.Hash, opts *rsa.PSSOptions) error {
	rsaKey, ok := pub.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("scwkms Sign: unexpected public key type %T for RSA-PSS", pub)
	}
	maxSaltLength := rsaKey.Size() - h.Size() - 2
	switch opts.SaltLength {
	case rsa.PSSSaltLengthAuto, maxSaltLength:
		return nil
	case rsa.PSSSaltLengthEqualsHash:
		return fmt.Errorf("scwkms Sign: RSA-PSS salt length equal to the hash length is not supported, "+
			"Scaleway always uses the maximum salt length (%d bytes); "+
			"these keys cannot be used to sign X.509 certificates or TLS handshakes", maxSaltLength)
	default:
		return fmt.Errorf("scwkms Sign: RSA-PSS salt length %d is not supported, "+
			"Scaleway always uses the maximum salt length (%d bytes)", opts.SaltLength, maxSaltLength)
	}
}

// SignatureAlgorithm returns the signature algorithm of this signer.
// This is used when signing certificates to correctly encode the algorithm
// identifier — especially important to distinguish RSA-PKCS1 from RSA-PSS.
func (s *Signer) SignatureAlgorithm() x509.SignatureAlgorithm {
	return s.algorithm
}

// normalizeECDSASignature ensures the signature bytes are in ASN.1 DER format.
// If the signature is 2×curveByteLen bytes (raw IEEE P-1363 r‖s), it is
// re-encoded as DER SEQUENCE { INTEGER r, INTEGER s }.
// If the length does not match the raw format, the bytes are returned as-is
// (assumed to already be DER).
func normalizeECDSASignature(sig []byte, pubKey *ecdsa.PublicKey) ([]byte, error) {
	curveByteLen := (pubKey.Curve.Params().BitSize + 7) / 8
	if len(sig) != curveByteLen*2 {
		// Not raw P-1363; assume DER and return unchanged.
		return sig, nil
	}

	// Raw P-1363 format: encode as DER SEQUENCE { INTEGER r, INTEGER s }.
	r := new(big.Int).SetBytes(sig[:curveByteLen])
	sv := new(big.Int).SetBytes(sig[curveByteLen:])

	var b cryptobyte.Builder
	b.AddASN1(cryptobyteasn1.SEQUENCE, func(b *cryptobyte.Builder) {
		b.AddASN1BigInt(r)
		b.AddASN1BigInt(sv)
	})
	return b.Bytes()
}
