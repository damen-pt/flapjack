package pki

import (
	"crypto"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"
)

// Expiring reports the certificate in file if it ends within d: its
// subject and end. ok is false for a file that holds no certificate.
func Expiring(file string, d time.Duration, now time.Time) (subject string, end time.Time, expiring, ok bool) {
	c, err := ParseCertFile(file)
	if err != nil {
		return "", time.Time{}, false, false
	}
	subject = c.Subject.CommonName
	if id, err := IdentityOf(c); err == nil {
		subject = id.String()
	}
	return subject, c.NotAfter, c.NotAfter.Sub(now) < d, true
}

// Renew re-issues the certificate in certFile (with a new key in keyFile)
// from ca for the same identity (a cluster certificate) or the same hosts
// (a boot server certificate), valid for ttl. The files keep their mode
// and group, so the service still reads them. It is how the head's own
// certificates are rotated before they end.
func Renew(ca *CA, certFile, keyFile string, ttl time.Duration) (*x509.Certificate, error) {
	old, err := ParseCertFile(certFile)
	if err != nil {
		return nil, err
	}
	var c tls.Certificate
	if id, err := IdentityOf(old); err == nil {
		c, err = ca.Issue(id, ttl)
		if err != nil {
			return nil, err
		}
	} else {
		var hosts []string
		for _, ip := range old.IPAddresses {
			hosts = append(hosts, ip.String())
		}
		hosts = append(hosts, old.DNSNames...)
		if c, err = ca.IssueServer(hosts, ttl); err != nil {
			return nil, err
		}
	}
	key, err := KeyPEM(c.PrivateKey.(crypto.Signer))
	if err != nil {
		return nil, err
	}
	if err := replaceLike(keyFile, key, 0o600); err != nil {
		return nil, err
	}
	if err := replaceLike(certFile, chainPEM(c), 0o644); err != nil {
		return nil, err
	}
	return c.Leaf, nil
}

// replaceLike atomically replaces path with b, keeping its mode and
// group (def if it does not exist).
func replaceLike(path string, b []byte, def os.FileMode) error {
	mode, gid := def, -1
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
		if st, ok := fi.Sys().(*syscall.Stat_t); ok {
			gid = int(st.Gid)
		}
	} else if !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return err
	}
	if gid >= 0 {
		if err := tmp.Chown(-1, gid); err != nil {
			tmp.Close()
			return err
		}
	}
	if err := tmp.Chmod(mode); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// WriteRenewed writes a certificate and key (0600) that their holder
// renewed for itself, replacing earlier ones.
func WriteRenewed(certFile, keyFile string, c tls.Certificate) error {
	key, err := KeyPEM(c.PrivateKey.(crypto.Signer))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(certFile), 0o700); err != nil {
		return err
	}
	if err := replaceLike(keyFile, key, 0o600); err != nil {
		return err
	}
	return replaceLike(certFile, chainPEM(c), 0o644)
}

// Newest serves whichever of several certificate sources currently holds
// the certificate that ends last and is valid now: an identity an admin
// installed, and one its holder renewed itself, whichever is fresher.
// Sources are file pairs that may not exist yet.
func Newest(pairs ...[2]string) func() *tls.Certificate {
	type src struct {
		cert, key string
		stamp     [2]time.Time
		cur       *tls.Certificate
	}
	var mu sync.Mutex
	srcs := make([]*src, len(pairs))
	for i, p := range pairs {
		srcs[i] = &src{cert: p[0], key: p[1]}
	}
	return func() *tls.Certificate {
		mu.Lock()
		defer mu.Unlock()
		var best *tls.Certificate
		now := time.Now()
		for _, s := range srcs {
			var st [2]time.Time
			okStat := true
			for i, p := range []string{s.cert, s.key} {
				fi, err := os.Stat(p)
				if err != nil {
					okStat = false
					break
				}
				st[i] = fi.ModTime()
			}
			if okStat && (s.cur == nil || st != s.stamp) {
				if c, err := tls.LoadX509KeyPair(s.cert, s.key); err == nil {
					s.cur, s.stamp = &c, st
				}
			}
			c := s.cur
			if c == nil || c.Leaf == nil || now.After(c.Leaf.NotAfter) || now.Before(c.Leaf.NotBefore) {
				continue
			}
			if best == nil || c.Leaf.NotAfter.After(best.Leaf.NotAfter) {
				best = c
			}
		}
		if best == nil {
			// Nothing valid: serve what there is, so the peer says why.
			for _, s := range srcs {
				if s.cur != nil {
					return s.cur
				}
			}
		}
		return best
	}
}
