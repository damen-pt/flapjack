package server

import (
	"net"
	"sync"
)

// perIPLimit is how many connections one address may hold on the
// provisioning network's listeners. A node needs a few (its iPXE, dracut,
// its agent's long-poll and content fetches); without a bound, anything
// on that network could hold every file descriptor with slow readers of
// the iPXE binaries, which need no credential.
const perIPLimit = 64

// limitPerIP closes connections from an address already holding max.
func limitPerIP(ln net.Listener, max int) net.Listener {
	return &ipLimiter{Listener: ln, max: max, open: map[string]int{}}
}

type ipLimiter struct {
	net.Listener
	max  int
	mu   sync.Mutex
	open map[string]int
}

func (l *ipLimiter) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		host, _, _ := net.SplitHostPort(c.RemoteAddr().String())
		l.mu.Lock()
		if l.open[host] >= l.max {
			l.mu.Unlock()
			c.Close()
			continue
		}
		l.open[host]++
		l.mu.Unlock()
		return &limitedConn{Conn: c, release: func() {
			l.mu.Lock()
			if l.open[host]--; l.open[host] <= 0 {
				delete(l.open, host)
			}
			l.mu.Unlock()
		}}, nil
	}
}

type limitedConn struct {
	net.Conn
	once    sync.Once
	release func()
}

func (c *limitedConn) Close() error {
	c.once.Do(c.release)
	return c.Conn.Close()
}
