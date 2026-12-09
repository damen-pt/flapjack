package tftp

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestLongTimeoutDeclined: a client asking for a long per-packet timeout
// gets the default instead, so an unacknowledged request frees its slot
// within seconds.
func TestLongTimeoutDeclined(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "undionly.kpxe"), make([]byte, 4096), 0o644)
	root, _ := os.OpenRoot(dir)
	defer root.Close()
	conn, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer conn.Close()
	go (&Server{Root: root, MaxTransfers: 1}).Serve(conn)
	c, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer c.Close()
	c.WriteTo([]byte("\x00\x01undionly.kpxe\x00octet\x00timeout\x00255\x00blksize\x001024\x00"), conn.LocalAddr())
	buf := make([]byte, 600)
	c.SetReadDeadline(time.Now().Add(2 * time.Second))
	n, _, err := c.ReadFrom(buf)
	if err != nil || strings.Contains(string(buf[:n]), "timeout") {
		t.Fatalf("OACK %q %v", buf[:n], err)
	}
	// Never acknowledged: with 1 s x 5 tries the slot frees in ~5 s.
	start := time.Now()
	c2, _ := net.ListenPacket("udp4", "127.0.0.1:0")
	defer c2.Close()
	for time.Since(start) < 10*time.Second {
		c2.WriteTo([]byte("\x00\x01undionly.kpxe\x00octet\x00"), conn.LocalAddr())
		c2.SetReadDeadline(time.Now().Add(time.Second))
		if n, _, err := c2.ReadFrom(buf); err == nil && n > 4 {
			return
		}
	}
	t.Fatal("the slot was still held after 10 s")
}
