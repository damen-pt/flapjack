package tentacle

import (
	"crypto/tls"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/damen-pt/flapjack/internal/pki"
	"github.com/damen-pt/flapjack/internal/server"
	"github.com/damen-pt/flapjack/internal/store"
)

// TestTentacleRenewsItself: a tentacle renews its certificate through
// the head, and then serves the renewed one, which lasts longer.
func TestTentacleRenewsItself(t *testing.T) {
	dir := t.TempDir()
	ca, _ := pki.NewCA("test")
	headCert, _ := ca.Issue(pki.Identity{Role: pki.Head, Name: "head"}, time.Hour)
	installed, _ := ca.Issue(pki.Identity{Role: pki.Tentacle, Name: "r1"}, time.Hour)
	inst := [2]string{filepath.Join(dir, "tentacle.pem"), filepath.Join(dir, "tentacle.key")}
	if err := pki.WriteRenewed(inst[0], inst[1], installed); err != nil {
		t.Fatal(err)
	}
	renewed := [2]string{filepath.Join(dir, "identity", "tentacle.pem"), filepath.Join(dir, "identity", "tentacle.key")}
	cert := pki.Newest(inst, renewed)

	st, _ := store.Open(filepath.Join(dir, "state.json"), nil)
	tapi := &server.Tentacles{Overlays: &server.Overlays{Store: st}, CA: ca, Racks: []string{"r1"}}
	srv := httptest.NewUnstartedServer(tapi.Handler())
	srv.TLS = pki.ServerConfig(pki.Static(headCert), ca.Pool, tapi.Allow, false)
	srv.TLS.Certificates = []tls.Certificate{headCert}
	srv.Config.ErrorLog = log.New(io.Discard, "", 0)
	srv.StartTLS()
	defer srv.Close()
	tt := &Tentacle{Rack: "r1", Head: srv.URL, Up: &http.Client{Transport: &http.Transport{TLSClientConfig: pki.ClientConfig(cert, ca.Pool, pki.AnyOf(pki.Head))}}}
	if err := tt.renew(t.Context(), renewed); err != nil {
		t.Fatal(err)
	}
	got := cert()
	if got.Leaf.NotAfter.Sub(time.Now()) < 29*24*time.Hour {
		t.Fatalf("still serving the installed certificate (ends %s)", got.Leaf.NotAfter)
	}
	if id, _ := pki.IdentityOf(got.Leaf); id != (pki.Identity{Role: pki.Tentacle, Name: "r1"}) {
		t.Fatalf("renewed as %v", id)
	}
	tapi.SetRacks(nil)
	if err := tt.renew(t.Context(), renewed); err == nil {
		t.Fatal("a delisted tentacle renewed")
	}
}
