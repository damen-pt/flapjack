package bmc

import (
	"os"
	"path/filepath"
	"testing"
)

func TestCredential(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "r1n01"), []byte("s3cret\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "r1n02"), []byte("root\nother\n"), 0o600)
	if u, p, err := Credential(dir, "r1n01", "admin"); err != nil || u != "admin" || p != "s3cret" {
		t.Fatalf("%q %q %v", u, p, err)
	}
	if u, p, err := Credential(dir, "r1n02", "admin"); err != nil || u != "root" || p != "other" {
		t.Fatalf("%q %q %v", u, p, err)
	}
	for _, bad := range []string{"../etc/shadow", "", ".hidden", "a/b"} {
		if _, _, err := Credential(dir, bad, "admin"); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}
