package overlay

import (
	"bytes"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type mapContent map[string][]byte

func (m mapContent) Open(d string) (io.ReadCloser, error) {
	return io.NopCloser(bytes.NewReader(m[d])), nil
}

// TestUnsafeParentIsSkipped: a user who can write a managed path's
// grandparent swaps its parent for a symlink to /root/.ssh. The agent
// must not follow it there, and says why.
func TestUnsafeParentIsSkipped(t *testing.T) {
	top := t.TempDir()
	alice := filepath.Join(top, "home", "alice")
	os.MkdirAll(filepath.Join(alice, ".ssh"), 0o755)
	os.MkdirAll(filepath.Join(top, "root", ".ssh"), 0o700)
	admin := []byte("ssh-ed25519 ADMIN admin\n")
	os.WriteFile(filepath.Join(top, "root", ".ssh", "authorized_keys"), admin, 0o600)
	os.Chmod(alice, 0o777) // stands in for a directory another user owns

	key := []byte("ssh-ed25519 ALICE alice\n")
	m := Manifest{Entries: map[string]Entry{
		"/home/alice/.ssh/authorized_keys": {Kind: KindFile, Digest: Digest(key), Mode: 0o644},
		"/etc/motd":                        {Kind: KindFile, Digest: Digest(key)},
	}}
	os.Rename(filepath.Join(alice, ".ssh"), filepath.Join(alice, ".ssh.old"))
	os.Symlink("../../root/.ssh", filepath.Join(alice, ".ssh"))
	root, _ := os.OpenRoot(top)
	defer root.Close()
	a := &Applier{Root: root, Content: mapContent{Digest(key): key}}
	res, err := a.Apply(Manifest{Entries: map[string]Entry{}}, m)
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(filepath.Join(top, "root", ".ssh", "authorized_keys")); !bytes.Equal(got, admin) {
		t.Fatalf("the agent followed the planted symlink: %q", got)
	}
	if len(res.Skipped) != 1 || !strings.Contains(res.Skipped[0].Reason, "home/alice") {
		t.Fatalf("skipped %v", res.Skipped)
	}
	if _, err := os.Stat(filepath.Join(top, "etc", "motd")); err != nil {
		t.Fatal("a safe path was not written")
	}
	drift, _ := a.Verify(m)
	if len(drift) != 1 || !strings.Contains(drift[0].Problem, "unsafe parent") {
		t.Fatalf("drift %v", drift)
	}

	// A service's own directory (/etc/munge, owned by munge) may hold a
	// managed file: only the directories passed through must be safe.
	os.MkdirAll(filepath.Join(top, "etc", "munge"), 0o700)
	os.Chmod(filepath.Join(top, "etc", "munge"), 0o777) // stands in for another owner
	svc := Manifest{Entries: map[string]Entry{"/etc/munge/munge.key": {Kind: KindFile, Digest: Digest(key), Mode: 0o400}}}
	if res, err := a.Apply(Manifest{Entries: map[string]Entry{}}, svc); err != nil || len(res.Skipped) != 0 {
		t.Fatalf("file in a service-owned directory: %v %v", err, res.Skipped)
	}
	// But nothing below it.
	deep := Manifest{Entries: map[string]Entry{"/etc/munge/sub/x": {Kind: KindFile, Digest: Digest(key)}}}
	if res, _ := a.Apply(Manifest{Entries: map[string]Entry{}}, deep); len(res.Skipped) != 1 {
		t.Fatalf("path through a service-owned directory: %v", res.Skipped)
	}

	// A symlinked directory the agent's own user controls (/var/run -> ../run) is fine.
	os.MkdirAll(filepath.Join(top, "run"), 0o755)
	os.MkdirAll(filepath.Join(top, "var"), 0o755)
	os.Symlink("../run", filepath.Join(top, "var", "run"))
	ok := Manifest{Entries: map[string]Entry{"/var/run/x": {Kind: KindFile, Digest: Digest(key)}}}
	if res, err := a.Apply(Manifest{Entries: map[string]Entry{}}, ok); err != nil || len(res.Skipped) != 0 {
		t.Fatalf("safe symlinked parent: %v %v", err, res.Skipped)
	}
	if _, err := os.Stat(filepath.Join(top, "run", "x")); err != nil {
		t.Fatal(err)
	}
}
