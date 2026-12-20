package tss2

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/binary"
	"io"
	"testing"

	"github.com/google/go-tpm/legacy/tpm2"
	tpm2d "github.com/google/go-tpm/tpm2"
	"github.com/google/go-tpm/tpm2/transport"
	"github.com/google/go-tpm/tpmutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"go.step.sm/crypto/internal/utils/cryptoutil"
)

var defaultKeyParamsEC = tpm2.Public{
	Type:       tpm2.AlgECC,
	NameAlg:    tpm2.AlgSHA256,
	Attributes: tpm2.FlagSignerDefault ^ tpm2.FlagRestricted,
	ECCParameters: &tpm2.ECCParams{
		Sign: &tpm2.SigScheme{
			Alg:  tpm2.AlgECDSA,
			Hash: tpm2.AlgSHA256,
		},
		CurveID: tpm2.CurveNISTP256,
	},
}

var defaultKeyParamsRSA = tpm2.Public{
	Type:       tpm2.AlgRSA,
	NameAlg:    tpm2.AlgSHA256,
	Attributes: tpm2.FlagSignerDefault ^ tpm2.FlagRestricted,
	RSAParameters: &tpm2.RSAParams{
		Sign: &tpm2.SigScheme{
			Alg:  tpm2.AlgRSASSA,
			Hash: tpm2.AlgSHA256,
		},
		KeyBits: 2048,
	},
}

var defaultKeyParamsRSAPSS = tpm2.Public{
	Type:       tpm2.AlgRSA,
	NameAlg:    tpm2.AlgSHA256,
	Attributes: tpm2.FlagSignerDefault ^ tpm2.FlagRestricted,
	RSAParameters: &tpm2.RSAParams{
		Sign: &tpm2.SigScheme{
			Alg:  tpm2.AlgRSAPSS,
			Hash: tpm2.AlgSHA256,
		},
		KeyBits: 2048,
	},
}

func assertMaybeError(t assert.TestingT, err error, msgAndArgs ...any) bool {
	return true
}

func TestSign(t *testing.T) {
	rw := openTPM(t)
	t.Cleanup(func() {
		assert.NoError(t, rw.Close())
	})

	keyHnd, _, err := tpm2.CreatePrimary(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", ECCSRKTemplate)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tpm2.FlushContext(rw, keyHnd))
	})

	tests := []struct {
		name      string
		params    tpm2.Public
		opts      crypto.SignerOpts
		assertion assert.ErrorAssertionFunc
	}{
		{"ok ECDSA", defaultKeyParamsEC, crypto.SHA256, assert.NoError},
		{"ok RSA", defaultKeyParamsRSA, crypto.SHA256, assert.NoError},
		{"ok RSAPSS PSSSaltLengthAuto", defaultKeyParamsRSAPSS, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthAuto, Hash: crypto.SHA256,
		}, assert.NoError},
		{"ok RSAPSS PSSSaltLengthEqualsHash", defaultKeyParamsRSAPSS, &rsa.PSSOptions{
			SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256,
		}, assert.NoError},
		{"ok RSAPSS SaltLength=32", defaultKeyParamsRSAPSS, &rsa.PSSOptions{
			SaltLength: 32, Hash: crypto.SHA256,
		}, assert.NoError},
		// 222 is the largest salt possible when signing with a 2048 bit key. Go
		// crypto will use this value when rsa.PSSSaltLengthAuto is set.
		//
		// TPM 2.0's TPM_ALG_RSAPSS algorithm, uses the maximum possible salt
		// length. However, as of TPM revision 1.16, TPMs which follow FIPS
		// 186-4 will interpret TPM_ALG_RSAPSS using salt length equal to the
		// digest length.
		{"RSAPSS SaltLength=222", defaultKeyParamsRSAPSS, &rsa.PSSOptions{
			SaltLength: 222, Hash: crypto.SHA256,
		}, assertMaybeError},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			priv, pub, _, _, _, err := tpm2.CreateKey(rw, keyHnd, tpm2.PCRSelection{}, "", "", tt.params)
			require.NoError(t, err)

			signer, err := CreateSigner(rw, New(pub, priv))
			require.NoError(t, err)

			// Set the ECC SRK template used for testing
			signer.SetSRKTemplate(ECCSRKTemplate)

			hash := crypto.SHA256.New()
			hash.Write([]byte("rulingly-quailed-cloacal-indifferentist-roughhoused-self-mad"))
			sum := hash.Sum(nil)

			sig, err := signer.Sign(rand.Reader, sum, tt.opts)
			tt.assertion(t, err)
			if err != nil {
				return
			}

			// Signature validation using Go crypto
			switch pub := signer.Public().(type) {
			case *ecdsa.PublicKey:
				assert.Equal(t, tpm2.AlgECC, tt.params.Type)
				assert.True(t, ecdsa.VerifyASN1(pub, sum, sig))
			case *rsa.PublicKey:
				assert.Equal(t, tpm2.AlgRSA, tt.params.Type)
				switch tt.params.RSAParameters.Sign.Alg {
				case tpm2.AlgRSASSA:
					assert.NoError(t, rsa.VerifyPKCS1v15(pub, tt.opts.HashFunc(), sum, sig))
				case tpm2.AlgRSAPSS:
					opts, ok := tt.opts.(*rsa.PSSOptions)
					require.True(t, ok)
					assert.NoError(t, rsa.VerifyPSS(pub, opts.Hash, sum, sig, opts))
				default:
					t.Errorf("unexpected RSAParameters.Sign.Alg %v", tt.params.RSAParameters.Sign.Alg)
				}
			default:
				t.Errorf("unexpected PublicKey type %T", pub)
			}
		})
	}
}

func TestSign_nilOpts(t *testing.T) {
	rw := openTPM(t)
	t.Cleanup(func() {
		assert.NoError(t, rw.Close())
	})

	keyHnd, _, err := tpm2.CreatePrimary(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", ECCSRKTemplate)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tpm2.FlushContext(rw, keyHnd))
	})

	createSigner := func(t *testing.T, params tpm2.Public) *Signer {
		t.Helper()
		priv, pub, _, _, _, err := tpm2.CreateKey(rw, keyHnd, tpm2.PCRSelection{}, "", "", params)
		require.NoError(t, err)
		signer, err := CreateSigner(rw, New(pub, priv))
		require.NoError(t, err)
		signer.SetSRKTemplate(ECCSRKTemplate)
		return signer
	}

	ecSigner := createSigner(t, defaultKeyParamsEC)
	pub, ok := ecSigner.Public().(*ecdsa.PublicKey)
	require.True(t, ok)

	// A digest of any length is signed as ecdsa.PrivateKey.Sign would.
	for _, n := range []int{1, 16, 20, 31, 32, 33, 48, 64, 66} {
		digest := make([]byte, n)
		_, err := rand.Read(digest)
		require.NoError(t, err)
		digest[0] |= 0x80

		sig, err := ecSigner.Sign(rand.Reader, digest, nil)
		require.NoError(t, err, "%d-byte digest", n)
		assert.True(t, ecdsa.VerifyASN1(pub, digest, sig), "%d-byte digest", n)
	}

	_, err = ecSigner.Sign(rand.Reader, nil, nil)
	assert.Error(t, err)

	// RSA keys fail before using the TPM, so no key needs to be created.
	rsaSigner := &Signer{publicKey: &rsa.PublicKey{}}
	_, err = rsaSigner.Sign(rand.Reader, make([]byte, 32), nil)
	assert.ErrorIs(t, err, cryptoutil.ErrSignerOptsRequired)
}

func TestSign_rsaParent(t *testing.T) {
	rw := openTPM(t)
	t.Cleanup(func() {
		assert.NoError(t, rw.Close())
	})

	keyHnd, _, err := tpm2.CreatePrimary(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", RSASRKTemplate)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tpm2.FlushContext(rw, keyHnd))
	})

	priv, pub, _, _, _, err := tpm2.CreateKey(rw, keyHnd, tpm2.PCRSelection{}, "", "", defaultKeyParamsEC)
	require.NoError(t, err)

	tests := []struct {
		name      string
		opts      []TPMOption
		rsaParent bool
	}{
		{"ok rsaParent", []TPMOption{WithRSAParent()}, true},
		{"ok without rsaParent", nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			key := New(pub, priv, tt.opts...)

			der, err := MarshalPrivateKey(key)
			require.NoError(t, err)
			key, err = ParsePrivateKey(der)
			require.NoError(t, err)
			require.Equal(t, tt.rsaParent, key.RSAParent)

			signer, err := CreateSigner(rw, key)
			require.NoError(t, err)

			sum := sha256.Sum256([]byte("rsa-parent"))
			sig, err := signer.Sign(rand.Reader, sum[:], crypto.SHA256)
			require.NoError(t, err)

			publicKey, ok := signer.Public().(*ecdsa.PublicKey)
			require.True(t, ok)
			assert.True(t, ecdsa.VerifyASN1(publicKey, sum[:], sig))
		})
	}
}

func TestSign_SetTPM(t *testing.T) {
	var signer *Signer

	if t.Run("Setup", func(t *testing.T) {
		rw := openTPM(t)
		t.Cleanup(func() {
			assert.NoError(t, rw.Close())
		})
		keyHnd, _, err := tpm2.CreatePrimary(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", ECCSRKTemplate)
		require.NoError(t, err)
		t.Cleanup(func() {
			assert.NoError(t, tpm2.FlushContext(rw, keyHnd))
		})

		priv, pub, _, _, _, err := tpm2.CreateKey(rw, keyHnd, tpm2.PCRSelection{}, "", "", defaultKeyParamsEC)
		require.NoError(t, err)

		signer, err = CreateSigner(rw, New(pub, priv))
		require.NoError(t, err)
	}) {
		rw := openTPM(t)
		t.Cleanup(func() {
			assert.NoError(t, rw.Close())
		})
		require.NotNil(t, signer)

		// Set new tpm channel
		signer.SetCommandChannel(rw)

		// Set the ECC SRK template used for testing
		signer.SetSRKTemplate(ECCSRKTemplate)

		hash := crypto.SHA256.New()
		hash.Write([]byte("ungymnastic-theirn-cotwin-Summer-pemphigous-propagate"))
		sum := hash.Sum(nil)

		sig, err := signer.Sign(rand.Reader, sum, crypto.SHA256)
		require.NoError(t, err)

		publicKey, ok := signer.Public().(*ecdsa.PublicKey)
		require.True(t, ok)
		assert.True(t, ecdsa.VerifyASN1(publicKey, sum, sig))
	}
}

// commandCounter counts the TPM commands written to rw by command code. If
// secondLoadRC is set, it replaces the response code of the second Load.
type commandCounter struct {
	io.ReadWriter
	counts       map[tpmutil.Command]int
	last         tpmutil.Command
	secondLoadRC uint32
}

func (c *commandCounter) Write(p []byte) (int, error) {
	if len(p) >= 10 {
		c.last = tpmutil.Command(binary.BigEndian.Uint32(p[6:10]))
		c.counts[c.last]++
	}
	return c.ReadWriter.Write(p)
}

func (c *commandCounter) Read(p []byte) (int, error) {
	n, err := c.ReadWriter.Read(p)
	if c.secondLoadRC != 0 && c.last == tpm2.CmdLoad && c.counts[tpm2.CmdLoad] == 2 && n >= 10 {
		binary.BigEndian.PutUint32(p[6:10], c.secondLoadRC)
	}
	return n, err
}

// eccSRKH2Template is the TCG EK Credential Profile H-2 template, as used by
// github.com/foxboron/go-tpm-keyfiles for the SRK.
var eccSRKH2Template = tpm2d.TPMTPublic{
	Type:    tpm2d.TPMAlgECC,
	NameAlg: tpm2d.TPMAlgSHA256,
	ObjectAttributes: tpm2d.TPMAObject{
		FixedTPM:            true,
		FixedParent:         true,
		SensitiveDataOrigin: true,
		UserWithAuth:        true,
		NoDA:                true,
		Restricted:          true,
		Decrypt:             true,
	},
	Parameters: tpm2d.NewTPMUPublicParms(tpm2d.TPMAlgECC, &tpm2d.TPMSECCParms{
		Symmetric: tpm2d.TPMTSymDefObject{
			Algorithm: tpm2d.TPMAlgAES,
			KeyBits:   tpm2d.NewTPMUSymKeyBits(tpm2d.TPMAlgAES, tpm2d.TPMKeyBits(128)),
			Mode:      tpm2d.NewTPMUSymMode(tpm2d.TPMAlgAES, tpm2d.TPMAlgCFB),
		},
		CurveID: tpm2d.TPMECCNistP256,
	}),
	Unique: tpm2d.NewTPMUPublicID(tpm2d.TPMAlgECC, &tpm2d.TPMSECCPoint{
		X: tpm2d.TPM2BECCParameter{Buffer: []byte{}},
		Y: tpm2d.TPM2BECCParameter{Buffer: []byte{}},
	}),
}

func TestSign_srkFallback(t *testing.T) {
	rw := openTPM(t)
	t.Cleanup(func() {
		assert.NoError(t, rw.Close())
	})

	rsaSRK := func(t *testing.T) tpmutil.Handle {
		h, _, err := tpm2.CreatePrimary(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", RSASRKTemplate)
		require.NoError(t, err)
		return h
	}
	eccH2SRK := func(t *testing.T) tpmutil.Handle {
		rsp, err := tpm2d.CreatePrimary{
			PrimaryHandle: tpm2d.TPMRHOwner,
			InPublic:      tpm2d.New2B(eccSRKH2Template),
		}.Execute(transport.FromReadWriter(rw))
		require.NoError(t, err)
		return tpmutil.Handle(rsp.ObjectHandle)
	}

	otherSRK := func(t *testing.T) tpmutil.Handle {
		template := RSASRKTemplate
		template.Attributes ^= tpm2.FlagNoDA
		h, _, err := tpm2.CreatePrimary(rw, tpm2.HandleOwner, tpm2.PCRSelection{}, "", "", template)
		require.NoError(t, err)
		return h
	}

	tests := []struct {
		name          string
		srk           func(t *testing.T) tpmutil.Handle
		corrupt       bool
		secondLoadRC  uint32
		wantTemplate  tpm2.Public
		wantFirstLoad int
		wantErrCode   tpm2.RCFmt1
	}{
		{"ok RSA SRK", rsaSRK, false, 0, RSASRKTemplate, 1, 0},
		{"ok ECC H-2 SRK", eccH2SRK, false, 0, ECCSRKTemplate, 2, 0},
		{"fail no fallback", eccH2SRK, true, 0, tpm2.Public{}, 1, tpm2.RCInsufficient},
		// The second Load fails with TPM_RC_SIZE on parameter 1 (0x1d5), and
		// the error of the first one is returned.
		{"fail first error", otherSRK, false, 0x1d5, tpm2.Public{}, 2, tpm2.RCIntegrity},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srk := tt.srk(t)
			priv, pub, _, _, _, err := tpm2.CreateKey(rw, srk, tpm2.PCRSelection{}, "", "", defaultKeyParamsEC)
			require.NoError(t, err)
			require.NoError(t, tpm2.FlushContext(rw, srk))
			if tt.corrupt {
				// A truncated blob fails to unmarshal under any parent.
				priv = priv[:10]
			}

			counter := &commandCounter{ReadWriter: rw, counts: map[tpmutil.Command]int{}, secondLoadRC: tt.secondLoadRC}
			signer, err := CreateSigner(counter, New(pub, priv))
			require.NoError(t, err)

			sum := sha256.Sum256([]byte("srk-fallback"))
			for i, wantLoads := range []int{tt.wantFirstLoad, 1} {
				clear(counter.counts)
				sig, err := signer.Sign(rand.Reader, sum[:], crypto.SHA256)
				assert.Equal(t, wantLoads, counter.counts[tpm2.CmdCreatePrimary], "CreatePrimary in signature %d", i+1)
				assert.Equal(t, wantLoads, counter.counts[tpm2.CmdLoad], "Load in signature %d", i+1)
				if tt.wantErrCode != 0 {
					var perr tpm2.ParameterError
					require.ErrorAs(t, err, &perr)
					assert.Equal(t, tt.wantErrCode, perr.Code)
					assert.Nil(t, signer.srkTemplate)
					return
				}
				require.NoError(t, err)
				assert.True(t, ecdsa.VerifyASN1(signer.Public().(*ecdsa.PublicKey), sum[:], sig))
				assert.Equal(t, &tt.wantTemplate, signer.srkTemplate)
			}
		})
	}
}

func TestCreateSigner(t *testing.T) {
	var rw bytes.Buffer
	key, err := ParsePrivateKey(parsePEM(p256TSS2PEM))
	require.NoError(t, err)

	pub, err := tpm2.DecodePublic(key.PublicKey[2:])
	require.NoError(t, err)
	publicKey, err := pub.Key()
	require.NoError(t, err)

	modKey := func(fn TPMOption) *TPMKey {
		return New(key.PublicKey[2:], key.PrivateKey[2:], fn)
	}

	type args struct {
		rw  io.ReadWriter
		key *TPMKey
	}
	tests := []struct {
		name      string
		args      args
		want      *Signer
		assertion assert.ErrorAssertionFunc
	}{
		{"ok", args{&rw, key}, &Signer{
			rw: &rw, publicKey: publicKey, tpmKey: key,
		}, assert.NoError},
		{"fail rw", args{nil, key}, nil, assert.Error},
		{"fail key", args{&rw, nil}, nil, assert.Error},
		{"fail type", args{&rw, modKey(func(k *TPMKey) {
			k.Type = oidSealedKey
		})}, nil, assert.Error},
		{"fail policy", args{&rw, modKey(func(k *TPMKey) {
			k.Policy = []TPMPolicy{{CommandCode: 1, CommandPolicy: []byte("command-policy")}}
		})}, nil, assert.Error},
		{"fail authPolicy", args{&rw, modKey(func(k *TPMKey) {
			k.AuthPolicy = []TPMAuthPolicy{{Name: "auth", Policy: []TPMPolicy{{CommandCode: 1, CommandPolicy: []byte("command-policy")}}}}
		})}, nil, assert.Error},
		{"fail secret", args{&rw, modKey(func(k *TPMKey) {
			k.Secret = []byte("secret")
		})}, nil, assert.Error},
		{"fail parent", args{&rw, modKey(func(k *TPMKey) {
			k.Parent = 0
		})}, nil, assert.Error},
		{"fail publicKey", args{&rw, modKey(func(k *TPMKey) {
			k.PublicKey = key.PublicKey[2:]
		})}, nil, assert.Error},
		{"fail privateKey", args{&rw, modKey(func(k *TPMKey) {
			k.PrivateKey = key.PrivateKey[2:]
		})}, nil, assert.Error},
		{"fail decodePublic", args{&rw, modKey(func(k *TPMKey) {
			k.PublicKey = append([]byte{0, 6}, []byte("public")...)
		})}, nil, assert.Error},
		{"fail type", args{&rw, modKey(func(k *TPMKey) {
			p := tpm2.Public{
				Type:       tpm2.AlgSymCipher,
				NameAlg:    tpm2.AlgAES,
				Attributes: tpm2.FlagSignerDefault ^ tpm2.FlagRestricted,
				SymCipherParameters: &tpm2.SymCipherParams{
					Symmetric: &tpm2.SymScheme{
						Alg:     tpm2.AlgAES,
						KeyBits: 128,
						Mode:    tpm2.AlgCFB,
					},
					Unique: []byte{1, 2, 3, 4, 5, 6, 7, 8, 9, 0},
				},
			}
			b, err := p.Encode()
			if assert.NoError(t, err) {
				k.PublicKey = addPrefixLength(b)
			}
		})}, nil, assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := CreateSigner(tt.args.rw, tt.args.key)
			tt.assertion(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func TestTPMKey_Public(t *testing.T) {
	ecKey, err := ParsePrivateKey(parsePEM(p256TSS2PEM))
	require.NoError(t, err)
	rsaKey, err := ParsePrivateKey(parsePEM(rsaTSS2PEM))
	require.NoError(t, err)

	wantKey := func(key *TPMKey) crypto.PublicKey {
		pub, err := tpm2.DecodePublic(key.PublicKey[2:])
		require.NoError(t, err)
		publicKey, err := pub.Key()
		require.NoError(t, err)
		return publicKey
	}
	modKey := func(publicKey []byte) *TPMKey {
		return &TPMKey{
			Type:       oidLoadableKey,
			EmptyAuth:  true,
			Parent:     0x40000001,
			PublicKey:  publicKey,
			PrivateKey: ecKey.PrivateKey,
		}
	}
	errInvalidPublicKey := func(tt assert.TestingT, err error, i ...any) bool {
		return assert.EqualError(tt, err, "invalid TSS2 key: public key is invalid", i...)
	}

	tests := []struct {
		name      string
		key       *TPMKey
		want      crypto.PublicKey
		assertion assert.ErrorAssertionFunc
	}{
		{"ok ecdsa", ecKey, wantKey(ecKey), assert.NoError},
		{"ok rsa", rsaKey, wantKey(rsaKey), assert.NoError},
		{"fail nil", modKey(nil), nil, errInvalidPublicKey},
		{"fail empty", modKey([]byte{}), nil, errInvalidPublicKey},
		{"fail one byte", modKey([]byte{0}), nil, errInvalidPublicKey},
		{"fail no content", modKey([]byte{0, 0}), nil, assert.Error},
		{"fail truncated", modKey(ecKey.PublicKey[:len(ecKey.PublicKey)/2]), nil, assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var (
				got crypto.PublicKey
				err error
			)
			assert.NotPanics(t, func() {
				got, err = tt.key.Public()
			})
			tt.assertion(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_curveSigScheme(t *testing.T) {
	type args struct {
		curve elliptic.Curve
	}
	tests := []struct {
		name      string
		args      args
		want      *tpm2.SigScheme
		assertion assert.ErrorAssertionFunc
	}{
		{"ok P-256", args{elliptic.P256()}, &tpm2.SigScheme{
			Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA256,
		}, assert.NoError},
		{"ok P-2384", args{elliptic.P384()}, &tpm2.SigScheme{
			Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA384,
		}, assert.NoError},
		{"ok P-521", args{elliptic.P521()}, &tpm2.SigScheme{
			Alg: tpm2.AlgECDSA, Hash: tpm2.AlgSHA512,
		}, assert.NoError},
		{"fail P-224", args{elliptic.P224()}, nil, assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := curveSigScheme(tt.args.curve)
			tt.assertion(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_signECDSA_fail(t *testing.T) {
	rw := openTPM(t)
	t.Cleanup(func() {
		assert.NoError(t, rw.Close())
	})

	digest := func(h crypto.Hash) []byte {
		hh := h.New()
		hh.Write([]byte("Subotica-chronique-radiancy-inspirationally-transuming-Melbeta"))
		return hh.Sum(nil)
	}

	type args struct {
		rw     io.ReadWriter
		key    tpmutil.Handle
		digest []byte
		curve  elliptic.Curve
	}
	tests := []struct {
		name      string
		args      args
		want      []byte
		assertion assert.ErrorAssertionFunc
	}{
		{"fail curve", args{rw, handleOwner, digest(crypto.SHA224), elliptic.P224()}, nil, assert.Error},
		{"fail sign", args{nil, handleOwner, digest(crypto.SHA256), elliptic.P256()}, nil, assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := signECDSA(tt.args.rw, tt.args.key, tt.args.digest, tt.args.curve)
			tt.assertion(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}

func Test_signRSA_fail(t *testing.T) {
	rw := openTPM(t)
	t.Cleanup(func() {
		assert.NoError(t, rw.Close())
	})

	h := crypto.SHA256.New()
	h.Write([]byte("murmur-squinance-hoghide-jubilation-enteraden-samadh"))
	digest := h.Sum(nil)

	type args struct {
		rw     io.ReadWriter
		key    tpmutil.Handle
		digest []byte
		opts   crypto.SignerOpts
	}
	tests := []struct {
		name      string
		args      args
		want      []byte
		assertion assert.ErrorAssertionFunc
	}{
		{"fail HashToAlgorithm", args{rw, handleOwner, digest, crypto.SHA224}, nil, assert.Error},
		{"fail PSSOptions", args{rw, handleOwner, digest, &rsa.PSSOptions{
			Hash: crypto.SHA256, SaltLength: 222,
		}}, nil, assert.Error},
		{"fail sign", args{nil, handleOwner, digest, crypto.SHA256}, nil, assert.Error},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := signRSA(tt.args.rw, tt.args.key, tt.args.digest, tt.args.opts)
			tt.assertion(t, err)
			assert.Equal(t, tt.want, got)
		})
	}
}
