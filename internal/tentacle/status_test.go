package tentacle

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/damen-pt/flapjack/internal/overlay"
	"github.com/damen-pt/flapjack/internal/server"
)

// TestStatusQueueIsBounded: reports merge per node, big queues go up in
// batches under the head's limit, and a batch the head refuses (4xx) is
// dropped rather than retried forever.
func TestStatusQueueIsBounded(t *testing.T) {
	var mu sync.Mutex
	var sizes []int
	received := 0
	code := http.StatusNoContent
	head := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		var batch []server.NodeReport
		json.Unmarshal(b, &batch)
		mu.Lock()
		sizes = append(sizes, len(b))
		if code/100 == 2 {
			received += len(batch)
		}
		c := code
		mu.Unlock()
		w.WriteHeader(c)
	}))
	defer head.Close()
	tt := &Tentacle{Rack: "r1", Head: head.URL, Up: head.Client(), Flush: 50 * time.Millisecond}
	tt.init()

	// One node reporting many times keeps one merged report, bounded.
	for i := range 3 * maxChanges {
		tt.queueReport("n1", server.AgentReport{Generation: i, Changes: []overlay.Change{{Action: overlay.ActionUpdate, Path: "/etc/x"}}})
	}
	if got := tt.pending["n1"]; len(tt.pending) != 1 || len(got.Changes) != maxChanges || got.Generation != 3*maxChanges-1 {
		t.Fatalf("merged report: %d nodes, %d changes, generation %d", len(tt.pending), len(got.Changes), got.Generation)
	}
	// Nine nodes at the per-report cap are over the head's 32 MiB.
	for i := range 9 {
		tt.queueReport("big"+string(rune('0'+i)), server.AgentReport{Generation: 1, Error: strings.Repeat("x", 3_900_000)})
	}
	drain := func(wantPosts, wantReceived int) {
		ctx, cancel := context.WithCancel(context.Background())
		done := make(chan struct{})
		go func() { tt.flushLoop(ctx); close(done) }()
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			mu.Lock()
			n, got := len(sizes), received
			mu.Unlock()
			if got >= wantReceived && n >= wantPosts {
				time.Sleep(200 * time.Millisecond) // a retry would show up now
				break
			}
		}
		cancel()
		<-done
	}
	drain(2, 10)
	mu.Lock()
	for _, n := range sizes {
		if n > maxBatch+4<<20 {
			t.Errorf("a %d-byte batch", n)
		}
	}
	if len(sizes) < 2 || len(tt.pending) != 0 {
		t.Fatalf("%d posts, %d reports left", len(sizes), len(tt.pending))
	}
	sizes, code = nil, http.StatusBadRequest
	mu.Unlock()

	tt.queueReport("n2", server.AgentReport{Generation: 1})
	drain(1, 0)
	if len(tt.pending) != 0 || len(sizes) != 1 {
		t.Fatalf("a refused batch was retried: %d posts, %d left", len(sizes), len(tt.pending))
	}
}
