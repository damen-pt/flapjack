package tentacle

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/damen-pt/flapjack/internal/pki"
	"github.com/damen-pt/flapjack/internal/server"
)

// renewLoop renews the tentacle's certificate through the head at two
// thirds of its life, into files (DataDir/identity), which the serving
// certificate source picks up. A rack must not lose its relay because a
// certificate an admin issued ran out.
func (t *Tentacle) renewLoop(ctx context.Context, cert func() *tls.Certificate, files [2]string) {
	for {
		cur := cert()
		if cur == nil || cur.Leaf == nil {
			return
		}
		life := cur.Leaf.NotAfter.Sub(cur.Leaf.NotBefore)
		select {
		case <-ctx.Done():
			return
		case <-time.After(time.Until(cur.Leaf.NotBefore.Add(life * 2 / 3))):
		}
		for ctx.Err() == nil {
			err := t.renew(ctx, files)
			if err == nil {
				t.logf("tentacle %s: certificate renewed", t.Rack)
				break
			}
			t.logf("tentacle %s: certificate renewal: %v", t.Rack, err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(max(min(life/20, time.Hour), time.Minute)):
			}
		}
	}
}

func (t *Tentacle) renew(ctx context.Context, files [2]string) error {
	key, csr, err := pki.NewKey()
	if err != nil {
		return err
	}
	body, _ := json.Marshal(map[string][]byte{"csr": csr})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, t.Head+"/tentacle/v1/renew", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := t.Up.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 512))
		return fmt.Errorf("%s: %s", resp.Status, strings.TrimSpace(string(b)))
	}
	var out server.EnrollResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out); err != nil {
		return err
	}
	leaf, err := pki.ParseCert(out.Cert)
	if err != nil {
		return err
	}
	if id, err := pki.IdentityOf(leaf); err != nil || id != (pki.Identity{Role: pki.Tentacle, Name: t.Rack}) {
		return fmt.Errorf("the head issued %v, not tentacle %s", id, t.Rack)
	}
	if !key.Public().(ed25519.PublicKey).Equal(leaf.PublicKey) {
		return errors.New("the head's certificate is not for this key")
	}
	return pki.WriteRenewed(files[0], files[1], tls.Certificate{Certificate: [][]byte{leaf.Raw}, PrivateKey: key, Leaf: leaf})
}
