//go:build cgo && softhsm3

package pkcs11

import (
	"os"
	"runtime"
	"sync"

	"github.com/eclipse-keypont/crypto11/v2"

	"go.step.sm/crypto/mldsa"
)

var softHSM3Once sync.Once

// mustPKCS11 configures a *PKCS11 KMS to be used with SoftHSM3. This tests uses
// SoftHSM3 from https://github.com/pqctoday-org/pqctoday-hsm. To initialize,
// these tests, we should run:
//
//	softhsm2-util --init-token --free \
//	--token softhsm3-pkcs11-test --label softhsm3-pkcs11-test \
//	--so-pin password --pin password
//
// To delete we should run:
//
//	softhsm2-util --delete-token --token softhsm3-pkcs11-test
func mustPKCS11(t TBTesting) *PKCS11 {
	t.Helper()
	testModule = "SoftHSM3"
	testSupportEd25519 = true
	testSupportMLDSA = mldsa.Supported
	if runtime.GOARCH != "amd64" && runtime.GOARCH != "arm64" {
		t.Fatalf("softHSM3 test skipped on %s:%s", runtime.GOOS, runtime.GOARCH)
	}

	var paths []string
	switch runtime.GOOS {
	case "darwin":
		paths = []string{
			"/usr/local/lib/softhsm/libsofthsmv3.so",
			"/usr/local/lib/softhsm/libsofthsmv3.dylib",
			"/opt/homebrew/lib/softhsm/libsofthsmv3.so",
			"/opt/homebrew/lib/softhsm/libsofthsmv3.dylib",
		}
	case "linux":
		paths = []string{
			"/usr/lib/softhsm/libsofthsmv3.so",
		}
	default:
		t.Skipf("softHSM3 test skipped on %s", runtime.GOOS)
		return nil
	}

	var path string
	for _, p := range paths {
		if _, err := os.Stat(p); err == nil {
			path = p
			break
		}
	}
	if path == "" {
		t.Skipf("softHSM3 test skipped on %s: libsofthsmv3.so not found", runtime.GOOS)
	}
	p11, err := crypto11.Configure(&crypto11.Config{
		Path:       path,
		TokenLabel: "softhsm3-pkcs11-test",
		Pin:        "password",
	})
	if err != nil {
		t.Fatalf("failed to configure softHSM3 on %s: %v", runtime.GOOS, err)
	}

	k := &PKCS11{
		p11: p11,
	}

	// Setup
	softHSM3Once.Do(func() {
		setupTestKeys()
		teardown(t, k)
		setup(t, k)
	})

	return k
}
