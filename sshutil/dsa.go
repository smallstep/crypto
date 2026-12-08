package sshutil

import (
	"bytes"
	"crypto"
	"crypto/dsa" //nolint:staticcheck // support for DSA fingerprints
	"encoding/base64"
	"errors"
	"fmt"
	"math/big"

	"golang.org/x/crypto/ssh"
)

// dsaPublicKey is a minimal ssh.PublicKey for "ssh-dss" keys, which are no
// longer supported by golang.org/x/crypto/ssh. It can be used to compute
// fingerprints, but not to verify signatures.
type dsaPublicKey struct {
	key  *dsa.PublicKey
	blob []byte
}

// newDSAPublicKey returns an ssh.PublicKey for the given DSA public key.
func newDSAPublicKey(key *dsa.PublicKey) ssh.PublicKey {
	blob := ssh.Marshal(struct {
		Name       string
		P, Q, G, Y *big.Int
	}{ssh.InsecureKeyAlgoDSA, key.P, key.Q, key.G, key.Y}) //nolint:staticcheck // compatibility with older tooling
	return &dsaPublicKey{key: key, blob: blob}
}

func (k *dsaPublicKey) Type() string {
	return ssh.InsecureKeyAlgoDSA //nolint:staticcheck // compatibility with older tooling
}

func (k *dsaPublicKey) Marshal() []byte {
	return bytes.Clone(k.blob)
}

func (k *dsaPublicKey) Verify([]byte, *ssh.Signature) error {
	return errors.New("ssh: DSA signatures are not supported")
}

func (k *dsaPublicKey) CryptoPublicKey() crypto.PublicKey {
	return k.key
}

// parseDSAPublicKey parses an "ssh-dss" public key in SSH wire format.
func parseDSAPublicKey(blob []byte) (ssh.PublicKey, error) {
	var w struct {
		Name       string
		P, Q, G, Y *big.Int
		Rest       []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(blob, &w); err != nil {
		return nil, err
	}
	if w.Name != ssh.InsecureKeyAlgoDSA { //nolint:staticcheck // compatibility with older tooling
		return nil, fmt.Errorf("ssh: unexpected key type %q", w.Name)
	}
	if len(w.Rest) > 0 {
		return nil, errors.New("ssh: trailing junk in public key")
	}
	key := &dsa.PublicKey{
		Parameters: dsa.Parameters{P: w.P, Q: w.Q, G: w.G},
		Y:          w.Y,
	}
	return &dsaPublicKey{key: key, blob: bytes.Clone(blob)}, nil
}

// parseDSAAuthorizedKey parses the first key line in an authorized_keys
// file if it holds an "ssh-dss" key. Lines with options are not supported.
// The boolean return value reports whether the line holds an "ssh-dss" key.
func parseDSAAuthorizedKey(in []byte) (ssh.PublicKey, string, bool, error) {
	for len(in) > 0 {
		var line []byte
		line, in, _ = bytes.Cut(in, []byte{'\n'})
		line = bytes.TrimSpace(line)
		if len(line) == 0 || line[0] == '#' {
			continue
		}

		typ, rest, _ := bytes.Cut(line, []byte{' '})
		if string(typ) != ssh.InsecureKeyAlgoDSA { //nolint:staticcheck // compatibility with older tooling
			return nil, "", false, nil
		}
		b64, comment, _ := bytes.Cut(bytes.TrimSpace(rest), []byte{' '})
		blob, err := base64.StdEncoding.DecodeString(string(b64))
		if err != nil {
			return nil, "", true, err
		}
		key, err := parseDSAPublicKey(blob)
		if err != nil {
			return nil, "", true, err
		}
		return key, string(bytes.TrimSpace(comment)), true, nil
	}
	return nil, "", false, nil
}
