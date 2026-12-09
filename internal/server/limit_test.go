package server

import (
	"net"
	"testing"
	"time"
)

func TestLimitPerIP(t *testing.T) {
	raw, _ := net.Listen("tcp", "127.0.0.1:0")
	ln := limitPerIP(raw, 2)
	defer ln.Close()
	accepted := make(chan net.Conn, 10)
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepted <- c
		}
	}()
	var held []net.Conn
	for range 3 {
		c, _ := net.Dial("tcp", raw.Addr().String())
		held = append(held, c)
	}
	got := 0
	for done := false; !done; {
		select {
		case <-accepted:
			got++
		case <-time.After(300 * time.Millisecond):
			done = true
		}
	}
	if got != 2 {
		t.Fatalf("accepted %d of 3 from one address, limit 2", got)
	}
	held[2].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := held[2].Read(make([]byte, 1)); err == nil {
		t.Fatal("the third connection was not closed")
	}
}
