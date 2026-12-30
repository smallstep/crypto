package x509util

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestReadCertPool(t *testing.T) {
	type args struct {
		path string
	}
	tests := []struct {
		name         string
		args         args
		wantSubjects [][]byte
		wantErr      bool
	}{
		{"ok dir", args{"testdata/capath"}, [][]byte{[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 1"), []byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 2")}, false},
		{"ok dir 2", args{"testdata/capath2"}, [][]byte{[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 1"), []byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 2")}, false},
		{"ok file", args{"testdata/capath/cert.pem"}, [][]byte{[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 1"), []byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 2")}, false},
		{"ok files", args{"testdata/capath2/root1.crt,testdata/capath2/root2.crt"}, [][]byte{[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 1"), []byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 2")}, false},
		{"no certs", args{"testdata/secrets"}, nil, true},
		{"missing", args{"testdata/missing.pem"}, nil, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ReadCertPool(tt.args.path)
			if (err != nil) != tt.wantErr {
				t.Errorf("ReadCertPool() error = %v, wantErr %v", err, tt.wantErr)
				return
			}
			if got != nil {
				// nolint:staticcheck // there's no other way to compare two
				// certpools, https://github.com/golang/go/issues/46057 might
				// fix this.
				subjects := got.Subjects()
				if !reflect.DeepEqual(subjects, tt.wantSubjects) {
					t.Errorf("x509.CertPool.Subjects() got = %v, want %v", subjects, tt.wantSubjects)
				}
			}
		})
	}
}

func TestReadCertPool_SkipsSubdirectories(t *testing.T) {
	dir := t.TempDir()
	certData, err := os.ReadFile("testdata/capath/cert.pem")
	if err != nil {
		t.Fatalf("failed to read test cert: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), certData, 0o600); err != nil {
		t.Fatalf("failed to write test cert: %v", err)
	}
	if err := os.Mkdir(filepath.Join(dir, "subdir"), 0o700); err != nil {
		t.Fatalf("failed to create subdir: %v", err)
	}

	got, err := ReadCertPool(dir)
	if err != nil {
		t.Fatalf("ReadCertPool() unexpected error = %v", err)
	}
	wantSubjects := [][]byte{
		[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 1"),
		[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 2"),
	}
	// nolint:staticcheck // there's no other way to compare two
	// certpools, https://github.com/golang/go/issues/46057 might
	// fix this.
	if subjects := got.Subjects(); !reflect.DeepEqual(subjects, wantSubjects) {
		t.Errorf("x509.CertPool.Subjects() got = %v, want %v", subjects, wantSubjects)
	}

	onlySubdir := t.TempDir()
	if err := os.Mkdir(filepath.Join(onlySubdir, "subdir"), 0o700); err != nil {
		t.Fatalf("failed to create subdir: %v", err)
	}
	if _, err := ReadCertPool(onlySubdir); err == nil {
		t.Errorf("ReadCertPool() expected error for dir with only subdirs, got nil")
	}
}

func TestReadCertPool_Symlinks(t *testing.T) {
	dir := t.TempDir()
	certData, err := os.ReadFile("testdata/capath/cert.pem")
	if err != nil {
		t.Fatalf("failed to read test cert: %v", err)
	}

	// Simulate Kubernetes ConfigMap/Secret layout:
	//   ..data -> ..2026_12_30_00_00_00 (symlink to directory)
	//   cert.pem -> ..data/cert.pem (symlink to certificate file)
	realDir := filepath.Join(dir, "..2026_12_30_00_00_00")
	if err := os.Mkdir(realDir, 0o700); err != nil {
		t.Fatalf("failed to create target dir: %v", err)
	}
	if err := os.WriteFile(filepath.Join(realDir, "cert.pem"), certData, 0o600); err != nil {
		t.Fatalf("failed to write test cert: %v", err)
	}
	if err := os.Symlink(realDir, filepath.Join(dir, "..data")); err != nil {
		t.Fatalf("failed to create dir symlink: %v", err)
	}
	if err := os.Symlink(filepath.Join("..data", "cert.pem"), filepath.Join(dir, "cert.pem")); err != nil {
		t.Fatalf("failed to create cert symlink: %v", err)
	}

	got, err := ReadCertPool(dir)
	if err != nil {
		t.Fatalf("ReadCertPool() unexpected error = %v", err)
	}
	wantSubjects := [][]byte{
		[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 1"),
		[]byte("0\x191\x170\x15\x06\x03U\x04\x03\x13\x0ESmallstep CA 2"),
	}
	// nolint:staticcheck // there's no other way to compare two
	// certpools, https://github.com/golang/go/issues/46057 might
	// fix this.
	if subjects := got.Subjects(); !reflect.DeepEqual(subjects, wantSubjects) {
		t.Errorf("x509.CertPool.Subjects() got = %v, want %v", subjects, wantSubjects)
	}
}
