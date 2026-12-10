package cloudkms

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"fmt"
	"io"
	"os"
	"reflect"
	"testing"

	"cloud.google.com/go/kms/apiv1/kmspb"
	gax "github.com/googleapis/gax-go/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/pemutil"
)

func Test_NewSigner(t *testing.T) {
	pemBytes, err := os.ReadFile("testdata/pub.pem")
	require.NoError(t, err)
	pk, err := pemutil.ParseKey(pemBytes)
	require.NoError(t, err)

	type args struct {
		c          KeyManagementClient
		signingKey string
	}
	tests := []struct {
		name    string
		args    args
		want    *Signer
		wantErr bool
	}{
		{"ok", args{&MockClient{
			getPublicKey: func(_ context.Context, r *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
				assert.NotContains(t, r.Name, "cloudkms:")
				return &kmspb.PublicKey{Pem: string(pemBytes)}, nil
			},
		}, "signingKey"}, &Signer{client: &MockClient{}, signingKey: "signingKey", publicKey: pk}, false},
		{"ok with uri", args{&MockClient{
			getPublicKey: func(_ context.Context, r *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
				assert.NotContains(t, r.Name, "cloudkms:")
				return &kmspb.PublicKey{Pem: string(pemBytes)}, nil
			},
		}, "cloudkms:resource=signingKey"}, &Signer{client: &MockClient{}, signingKey: "signingKey", publicKey: pk}, false},
		{"ok with opaque uri", args{&MockClient{
			getPublicKey: func(_ context.Context, r *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
				assert.NotContains(t, r.Name, "cloudkms:")
				return &kmspb.PublicKey{Pem: string(pemBytes)}, nil
			},
		}, "cloudkms:signingKey"}, &Signer{client: &MockClient{}, signingKey: "signingKey", publicKey: pk}, false},
		{"fail get public key", args{&MockClient{
			getPublicKey: func(_ context.Context, r *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
				assert.NotContains(t, r.Name, "cloudkms:")
				return nil, fmt.Errorf("an error")
			},
		}, "signingKey"}, nil, true},
		{"fail parse pem", args{&MockClient{
			getPublicKey: func(_ context.Context, r *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
				assert.NotContains(t, r.Name, "cloudkms:")
				return &kmspb.PublicKey{Pem: string("bad pem")}, nil
			},
		}, "signingKey"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := NewSigner(tt.args.c, tt.args.signingKey)
			if (err != nil) != tt.wantErr {
				t.Errorf("NewSigner() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != nil {
				got.client = &MockClient{}
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("NewSigner() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_signer_Public(t *testing.T) {
	pemBytes, err := os.ReadFile("testdata/pub.pem")
	require.NoError(t, err)
	pk, err := pemutil.ParseKey(pemBytes)
	require.NoError(t, err)

	type fields struct {
		client     KeyManagementClient
		signingKey string
		publicKey  crypto.PublicKey
	}
	tests := []struct {
		name   string
		fields fields
		want   crypto.PublicKey
	}{
		{"ok", fields{&MockClient{}, "signingKey", pk}, pk},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signer{
				client:     tt.fields.client,
				signingKey: tt.fields.signingKey,
				publicKey:  tt.fields.publicKey,
			}
			if got := s.Public(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("signer.Public() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_signer_Sign(t *testing.T) {
	keyName := "projects/p/locations/l/keyRings/k/cryptoKeys/c/cryptoKeyVersions/1"
	okClient := &MockClient{
		asymmetricSign: func(_ context.Context, r *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
			assert.NotContains(t, r.Name, "cloudkms:")
			return &kmspb.AsymmetricSignResponse{Signature: []byte("ok signature")}, nil
		},
	}
	failClient := &MockClient{
		asymmetricSign: func(_ context.Context, r *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
			assert.NotContains(t, r.Name, "cloudkms:")
			return nil, fmt.Errorf("an error")
		},
	}

	type fields struct {
		client     KeyManagementClient
		signingKey string
	}
	type args struct {
		rand   io.Reader
		digest []byte
		opts   crypto.SignerOpts
	}
	tests := []struct {
		name    string
		fields  fields
		args    args
		want    []byte
		wantErr bool
	}{
		{"ok sha256", fields{okClient, keyName}, args{rand.Reader, []byte("digest"), crypto.SHA256}, []byte("ok signature"), false},
		{"ok sha384", fields{okClient, keyName}, args{rand.Reader, []byte("digest"), crypto.SHA384}, []byte("ok signature"), false},
		{"ok sha512", fields{okClient, keyName}, args{rand.Reader, []byte("digest"), crypto.SHA512}, []byte("ok signature"), false},
		{"fail MD5", fields{okClient, keyName}, args{rand.Reader, []byte("digest"), crypto.MD5}, nil, true},
		{"fail asymmetric sign", fields{failClient, keyName}, args{rand.Reader, []byte("digest"), crypto.SHA256}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signer{
				client:     tt.fields.client,
				signingKey: tt.fields.signingKey,
			}
			got, err := s.Sign(tt.args.rand, tt.args.digest, tt.args.opts)
			if (err != nil) != tt.wantErr {
				t.Errorf("signer.Sign() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("signer.Sign() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_signer_Sign_nilOpts(t *testing.T) {
	keyName := "projects/p/locations/l/keyRings/k/cryptoKeys/c/cryptoKeyVersions/1"
	client := &MockClient{
		asymmetricSign: func(_ context.Context, r *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
			var b []byte
			switch {
			case r.Digest.GetSha256() != nil:
				b = append([]byte("sha256:"), r.Digest.GetSha256()...)
			case r.Digest.GetSha384() != nil:
				b = append([]byte("sha384:"), r.Digest.GetSha384()...)
			case r.Digest.GetSha512() != nil:
				b = append([]byte("sha512:"), r.Digest.GetSha512()...)
			default:
				b = append([]byte("data:"), r.Data...)
			}
			return &kmspb.AsymmetricSignResponse{Signature: b}, nil
		},
	}

	p256 := &ecdsa.PublicKey{Curve: elliptic.P256()}
	p384 := &ecdsa.PublicKey{Curve: elliptic.P384()}
	p521 := &ecdsa.PublicKey{Curve: elliptic.P521()}
	sha256Digest := bytes.Repeat([]byte{1}, 32)
	sha384Digest := bytes.Repeat([]byte{2}, 48)
	sha512Digest := bytes.Repeat([]byte{3}, 64)

	tests := []struct {
		name      string
		publicKey crypto.PublicKey
		digest    []byte
		want      []byte
		wantErr   bool
	}{
		{"ok P-256", p256, sha256Digest, append([]byte("sha256:"), sha256Digest...), false},
		{"ok P-384", p384, sha384Digest, append([]byte("sha384:"), sha384Digest...), false},
		{"ok P-521", p521, sha512Digest, append([]byte("sha512:"), sha512Digest...), false},
		{"ok P-256 truncated", p256, sha384Digest, append([]byte("sha256:"), sha384Digest[:32]...), false},
		{"ok P-384 padded", p384, sha256Digest, append([]byte("sha384:"), append(make([]byte, 16), sha256Digest...)...), false},
		{"ok P-521 padded", p521, sha256Digest[:16], append([]byte("sha512:"), append(make([]byte, 48), sha256Digest[:16]...)...), false},
		{"ok P-384 truncated", p384, append(append([]byte{}, sha384Digest...), make([]byte, 18)...), append([]byte("sha384:"), sha384Digest...), false},
		{"ok ed25519", ed25519.PublicKey{}, []byte("message"), []byte("data:message"), false},
		{"fail P-521 digest length", p521, make([]byte, 66), nil, true},
		{"fail empty digest", p256, nil, nil, true},
		{"fail rsa", &rsa.PublicKey{}, sha256Digest, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signer{
				client:     client,
				signingKey: keyName,
				publicKey:  tt.publicKey,
			}
			got, err := s.Sign(rand.Reader, tt.digest, nil)
			if tt.wantErr {
				assert.Error(t, err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestSigner_SignatureAlgorithm(t *testing.T) {
	pemBytes, err := os.ReadFile("testdata/pub.pem")
	require.NoError(t, err)

	client := &MockClient{
		getPublicKey: func(_ context.Context, req *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
			var algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
			switch req.Name {
			case "ECDSA-SHA256":
				algorithm = kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256
			case "ECDSA-SHA384":
				algorithm = kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384
			case "SHA256-RSA-2048":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256
			case "SHA256-RSA-3072":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256
			case "SHA256-RSA-4096":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256
			case "SHA512-RSA-4096":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512
			case "SHA256-RSAPSS-2048":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256
			case "SHA256-RSAPSS-3072":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256
			case "SHA256-RSAPSS-4096":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA256
			case "SHA512-RSAPSS-4096":
				algorithm = kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512
			}
			return &kmspb.PublicKey{
				Pem:       string(pemBytes),
				Algorithm: algorithm,
			}, nil
		},
	}

	if err != nil {
		t.Fatal(err)
	}

	type fields struct {
		client     KeyManagementClient
		signingKey string
	}
	tests := []struct {
		name   string
		fields fields
		want   x509.SignatureAlgorithm
	}{
		{"ECDSA-SHA256", fields{client, "ECDSA-SHA256"}, x509.ECDSAWithSHA256},
		{"ECDSA-SHA384", fields{client, "ECDSA-SHA384"}, x509.ECDSAWithSHA384},
		{"SHA256-RSA-2048", fields{client, "SHA256-RSA-2048"}, x509.SHA256WithRSA},
		{"SHA256-RSA-3072", fields{client, "SHA256-RSA-3072"}, x509.SHA256WithRSA},
		{"SHA256-RSA-4096", fields{client, "SHA256-RSA-4096"}, x509.SHA256WithRSA},
		{"SHA512-RSA-4096", fields{client, "SHA512-RSA-4096"}, x509.SHA512WithRSA},
		{"SHA256-RSAPSS-2048", fields{client, "SHA256-RSAPSS-2048"}, x509.SHA256WithRSAPSS},
		{"SHA256-RSAPSS-3072", fields{client, "SHA256-RSAPSS-3072"}, x509.SHA256WithRSAPSS},
		{"SHA256-RSAPSS-4096", fields{client, "SHA256-RSAPSS-4096"}, x509.SHA256WithRSAPSS},
		{"SHA512-RSAPSS-4096", fields{client, "SHA512-RSAPSS-4096"}, x509.SHA512WithRSAPSS},
		{"unknown", fields{client, "UNKNOWN"}, x509.UnknownSignatureAlgorithm},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			signer, err := NewSigner(tt.fields.client, tt.fields.signingKey)
			if err != nil {
				t.Errorf("NewSigner() error = %v", err)
			}
			if got := signer.SignatureAlgorithm(); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("Signer.SignatureAlgorithm() = %v, want %v", got, tt.want)
			}
		})
	}
}

func Test_signer_Sign_truncatedECDSA(t *testing.T) {
	keyName := "projects/p/locations/l/keyRings/k/cryptoKeys/c/cryptoKeyVersions/1"
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)

	// newClient returns a client that signs the received digest with the given
	// key, failing if the digest type is not the expected one, like Cloud KMS.
	newClient := func(key *ecdsa.PrivateKey, want crypto.Hash) *MockClient {
		return &MockClient{
			asymmetricSign: func(_ context.Context, r *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
				var digest []byte
				switch want {
				case crypto.SHA256:
					digest = r.Digest.GetSha256()
				case crypto.SHA384:
					digest = r.Digest.GetSha384()
				case crypto.SHA512:
					digest = r.Digest.GetSha512()
				}
				if len(digest) != want.Size() {
					return nil, fmt.Errorf("unexpected digest %v", r.Digest)
				}
				sig, err := ecdsa.SignASN1(rand.Reader, key, digest)
				if err != nil {
					return nil, err
				}
				return &kmspb.AsymmetricSignResponse{Signature: sig}, nil
			},
		}
	}

	message := []byte("message")
	tests := []struct {
		name       string
		key        *ecdsa.PrivateKey
		hash       crypto.Hash
		wantDigest crypto.Hash
	}{
		{"P-256 SHA-256", p256Key, crypto.SHA256, crypto.SHA256},
		{"P-256 SHA-384", p256Key, crypto.SHA384, crypto.SHA256},
		{"P-256 SHA-512", p256Key, crypto.SHA512, crypto.SHA256},
		{"P-384 SHA-384", p384Key, crypto.SHA384, crypto.SHA384},
		{"P-384 SHA-512", p384Key, crypto.SHA512, crypto.SHA384},
		{"P-521 SHA-512", p521Key, crypto.SHA512, crypto.SHA512},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signer{
				client:     newClient(tt.key, tt.wantDigest),
				signingKey: keyName,
				publicKey:  tt.key.Public(),
			}
			h := tt.hash.New()
			h.Write(message)
			digest := h.Sum(nil)

			sig, err := s.Sign(rand.Reader, digest, tt.hash)
			require.NoError(t, err)
			assert.True(t, ecdsa.VerifyASN1(&tt.key.PublicKey, digest, sig))
		})
	}
}

func Test_signer_Sign_truncatedECDSA_invalidDigestLength(t *testing.T) {
	keyName := "projects/p/locations/l/keyRings/k/cryptoKeys/c/cryptoKeyVersions/1"
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name   string
		key    *ecdsa.PrivateKey
		hash   crypto.Hash
		digest []byte
	}{
		{"P-256 SHA-512 short", p256Key, crypto.SHA512, make([]byte, 40)},
		{"P-256 SHA-512 long", p256Key, crypto.SHA512, make([]byte, 80)},
		{"P-256 SHA-384 short", p256Key, crypto.SHA384, make([]byte, 32)},
		{"P-384 SHA-512 short", p384Key, crypto.SHA512, make([]byte, 48)},
		{"P-384 SHA-384 short", p384Key, crypto.SHA384, make([]byte, 32)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signer{
				client: &MockClient{
					asymmetricSign: func(context.Context, *kmspb.AsymmetricSignRequest, ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
						t.Fatal("AsymmetricSign should not be called")
						return nil, nil
					},
				},
				signingKey: keyName,
				publicKey:  tt.key.Public(),
			}
			sig, err := s.Sign(rand.Reader, tt.digest, tt.hash)
			assert.ErrorContains(t, err, "invalid digest length")
			assert.Nil(t, sig)
		})
	}
}

func Test_signer_Sign_notTruncated(t *testing.T) {
	keyName := "projects/p/locations/l/keyRings/k/cryptoKeys/c/cryptoKeyVersions/1"
	client := &MockClient{
		asymmetricSign: func(_ context.Context, r *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
			var b []byte
			switch {
			case r.Digest.GetSha256() != nil:
				b = append([]byte("sha256:"), r.Digest.GetSha256()...)
			case r.Digest.GetSha384() != nil:
				b = append([]byte("sha384:"), r.Digest.GetSha384()...)
			case r.Digest.GetSha512() != nil:
				b = append([]byte("sha512:"), r.Digest.GetSha512()...)
			default:
				b = append([]byte("data:"), r.Data...)
			}
			return &kmspb.AsymmetricSignResponse{Signature: b}, nil
		},
	}

	rsaKey := &rsa.PublicKey{}
	p521 := &ecdsa.PublicKey{Curve: elliptic.P521()}
	sha384Digest := bytes.Repeat([]byte{2}, 48)
	sha512Digest := bytes.Repeat([]byte{3}, 64)

	tests := []struct {
		name      string
		publicKey crypto.PublicKey
		digest    []byte
		opts      crypto.SignerOpts
		want      []byte
	}{
		{"rsa sha384", rsaKey, sha384Digest, crypto.SHA384, append([]byte("sha384:"), sha384Digest...)},
		{"rsa sha512", rsaKey, sha512Digest, crypto.SHA512, append([]byte("sha512:"), sha512Digest...)},
		{"rsa-pss sha512", rsaKey, sha512Digest, &rsa.PSSOptions{Hash: crypto.SHA512}, append([]byte("sha512:"), sha512Digest...)},
		{"ed25519", ed25519.PublicKey{}, []byte("message"), crypto.Hash(0), []byte("data:message")},
		{"P-521 sha512", p521, sha512Digest, crypto.SHA512, append([]byte("sha512:"), sha512Digest...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			s := &Signer{
				client:     client,
				signingKey: keyName,
				publicKey:  tt.publicKey,
			}
			got, err := s.Sign(rand.Reader, tt.digest, tt.opts)
			require.NoError(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_truncateECDSADigest(t *testing.T) {
	p256 := &ecdsa.PublicKey{Curve: elliptic.P256()}
	p384 := &ecdsa.PublicKey{Curve: elliptic.P384()}
	p521 := &ecdsa.PublicKey{Curve: elliptic.P521()}
	rsaKey := &rsa.PublicKey{}
	sha256Digest := bytes.Repeat([]byte{1}, 32)
	sha384Digest := bytes.Repeat([]byte{2}, 48)
	sha512Digest := bytes.Repeat([]byte{3}, 64)
	pssOpts := &rsa.PSSOptions{Hash: crypto.SHA512}

	tests := []struct {
		name       string
		key        crypto.PublicKey
		digest     []byte
		opts       crypto.SignerOpts
		wantDigest []byte
		wantOpts   crypto.SignerOpts
		wantErr    bool
	}{
		{"P-256 sha256", p256, sha256Digest, crypto.SHA256, sha256Digest, crypto.SHA256, false},
		{"P-256 sha384", p256, sha384Digest, crypto.SHA384, sha384Digest[:32], crypto.SHA256, false},
		{"P-256 sha512", p256, sha512Digest, crypto.SHA512, sha512Digest[:32], crypto.SHA256, false},
		{"P-384 sha256", p384, sha256Digest, crypto.SHA256, sha256Digest, crypto.SHA256, false},
		{"P-384 sha384", p384, sha384Digest, crypto.SHA384, sha384Digest, crypto.SHA384, false},
		{"P-384 sha512", p384, sha512Digest, crypto.SHA512, sha512Digest[:48], crypto.SHA384, false},
		{"P-521 sha512", p521, sha512Digest, crypto.SHA512, sha512Digest, crypto.SHA512, false},
		{"rsa sha512", rsaKey, sha512Digest, crypto.SHA512, sha512Digest, crypto.SHA512, false},
		{"rsa-pss sha512", rsaKey, sha512Digest, pssOpts, sha512Digest, pssOpts, false},
		{"rsa sha512 wrong length", rsaKey, sha256Digest, crypto.SHA512, sha256Digest, crypto.SHA512, false},
		{"ed25519", ed25519.PublicKey{}, []byte("message"), crypto.Hash(0), []byte("message"), crypto.Hash(0), false},
		{"fail P-256 sha512 short", p256, make([]byte, 40), crypto.SHA512, nil, nil, true},
		{"fail P-256 sha384 long", p256, sha512Digest, crypto.SHA384, nil, nil, true},
		{"fail P-384 sha384 short", p384, sha256Digest, crypto.SHA384, nil, nil, true},
		{"fail P-384 sha512 short", p384, sha384Digest, crypto.SHA512, nil, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			digest, opts, err := truncateECDSADigest(tt.key, tt.digest, tt.opts)
			if tt.wantErr {
				assert.ErrorContains(t, err, "invalid digest length")
				assert.Nil(t, digest)
				assert.Nil(t, opts)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tt.wantDigest, digest)
			assert.Equal(t, tt.wantOpts, opts)
		})
	}
}
