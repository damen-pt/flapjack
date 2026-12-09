// Package attest issues the single-use boot tickets that prove a node's
// enrollment comes from a boot the head served, and the tokens that gate
// image downloads.
package attest

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Tickets issues and redeems single-use boot tickets. The control plane issues a ticket
// when it power-cycles a node through its BMC and serves it only to that
// node's MAC; the node presents it once to obtain its boot credentials.
// This proves the boot was one the control plane started, from the
// expected network position, within TTL. It cannot stop an attacker who
// controls that network position at that moment.
//
// With Armed set, a ticket is issued only inside a boot window: Arm opens
// one for a MAC (the head does so when DHCP answers that MAC's iPXE, the
// moment a network boot is under way), and issuing a ticket closes it.
// Fetching a node's script from its address outside a boot, or a second
// time within one, yields no ticket; and if an impostor does take the
// window's ticket, the real node's enrollment then fails loudly instead
// of both succeeding.
type Tickets struct {
	Key []byte
	TTL time.Duration
	Now func() time.Time
	// Armed requires a boot window from Arm before Issue; ArmFor is how
	// long a window stays open (default 2 minutes).
	Armed  bool
	ArmFor time.Duration
	// UsedFile, if set, keeps the nonces of redeemed tickets that have not
	// expired, so a restart cannot make a spent ticket (readable in a
	// node's /proc/cmdline) good again. A ticket whose use cannot be
	// recorded is refused.
	UsedFile string

	mu       sync.Mutex
	loaded   bool
	used     map[string]time.Time // ticket nonce → expiry
	armed    map[string]time.Time // MAC → window close
	queue    []string             // redemptions not yet on disk
	queued   uint64               // redemptions queued so far
	appended int                  // lines appended since the last rewrite

	// Group commit of redemptions to UsedFile, as in the store.
	cmu      sync.Mutex
	written  *sync.Cond
	saving   bool
	saved    uint64
	finished uint64
	lastUpto uint64
	lastErr  error
}

// ErrNotArmed is returned by Issue for a MAC with no open boot window.
var ErrNotArmed = errors.New("no boot window open for this MAC")

// Arm opens (or reopens) a boot window for mac.
func (t *Tickets) Arm(mac string) {
	d := t.ArmFor
	if d <= 0 {
		d = 2 * time.Minute
	}
	now := t.now()
	t.mu.Lock()
	defer t.mu.Unlock()
	if t.armed == nil {
		t.armed = map[string]time.Time{}
	}
	for m, e := range t.armed {
		if now.After(e) {
			delete(t.armed, m)
		}
	}
	t.armed[strings.ToLower(mac)] = now.Add(d)
}

// disarm closes mac's boot window, reporting whether one was open.
func (t *Tickets) disarm(mac string) bool {
	t.mu.Lock()
	defer t.mu.Unlock()
	k := strings.ToLower(mac)
	e, ok := t.armed[k]
	delete(t.armed, k)
	return ok && !t.now().After(e)
}

var enc = base64.RawURLEncoding

func (t *Tickets) now() time.Time {
	if t.Now != nil {
		return t.Now()
	}
	return time.Now()
}

func (t *Tickets) sign(payload string) string {
	m := hmac.New(sha256.New, t.Key)
	m.Write([]byte(payload))
	return enc.EncodeToString(m.Sum(nil))
}

// Issue returns a ticket bound to mac.
func (t *Tickets) Issue(mac string) (string, error) {
	if len(t.Key) < 32 {
		return "", errors.New("ticket key must be at least 32 bytes")
	}
	if t.Armed && !t.disarm(mac) {
		return "", ErrNotArmed
	}
	nonce := rand.Text()
	payload := strings.Join([]string{strings.ToLower(mac), strconv.FormatInt(t.now().Add(t.TTL).Unix(), 10), nonce}, "|")
	return enc.EncodeToString([]byte(payload)) + "." + t.sign(payload), nil
}

// Redeem validates a ticket presented by mac and consumes it. Agents
// never send a raw ticket through a relay (see Proof); this is for tests
// and callers that hold the ticket themselves.
func (t *Tickets) Redeem(ticket, mac string) error {
	p64, sig, ok := strings.Cut(ticket, ".")
	if !ok {
		return errors.New("malformed ticket")
	}
	payload, err := t.payload(p64)
	if err != nil {
		return err
	}
	if !hmac.Equal([]byte(sig), []byte(t.sign(payload))) {
		return errors.New("invalid ticket signature")
	}
	return t.consume(payload, mac)
}

// proofLabel separates ticket proofs from every other use of the key.
const proofLabel = "flapjack-ticket-proof-v1\x00"

// Proof turns a ticket into what an agent sends to enroll: the ticket's
// public half (its payload) and a MAC over bound keyed with the ticket's
// secret half. A relay that sees both cannot bind the ticket to anything
// else (another CSR, another seal key), because it never sees the secret
// half.
func Proof(ticket string, bound []byte) (payload string, proof []byte, err error) {
	p64, sig, ok := strings.Cut(ticket, ".")
	if !ok || p64 == "" || sig == "" {
		return "", nil, errors.New("malformed ticket")
	}
	return p64, proofMAC(sig, bound), nil
}

func proofMAC(sig string, bound []byte) []byte {
	m := hmac.New(sha256.New, []byte(sig))
	m.Write([]byte(proofLabel))
	m.Write(bound)
	return m.Sum(nil)
}

// RedeemProof validates a ticket presented as Proof made it, bound to
// bound, by mac, and consumes it.
func (t *Tickets) RedeemProof(p64 string, proof, bound []byte, mac string) error {
	if strings.Contains(p64, ".") {
		return errors.New("raw boot tickets are refused: send a ticket proof (is the agent current?)")
	}
	payload, err := t.payload(p64)
	if err != nil {
		return err
	}
	if !hmac.Equal(proof, proofMAC(t.sign(payload), bound)) {
		return errors.New("invalid ticket proof")
	}
	return t.consume(payload, mac)
}

func (t *Tickets) payload(p64 string) (string, error) {
	if len(t.Key) < 32 {
		return "", errors.New("ticket key must be at least 32 bytes")
	}
	raw, err := enc.DecodeString(p64)
	if err != nil {
		return "", errors.New("malformed ticket")
	}
	return string(raw), nil
}

// consume checks a genuine payload's expiry and MAC and spends it.
func (t *Tickets) consume(payload, mac string) error {
	f := strings.Split(payload, "|")
	if len(f) != 3 {
		return errors.New("malformed ticket")
	}
	exp, err := strconv.ParseInt(f[1], 10, 64)
	if err != nil {
		return errors.New("malformed ticket")
	}
	now := t.now()
	if now.Unix() > exp {
		return errors.New("ticket expired")
	}
	if f[0] != strings.ToLower(mac) {
		return errors.New("ticket issued to a different MAC")
	}
	t.mu.Lock()
	if err := t.loadUsed(); err != nil {
		t.mu.Unlock()
		return err
	}
	if e, dup := t.used[f[2]]; dup && !now.After(e) {
		t.mu.Unlock()
		return errors.New("ticket already used")
	}
	t.used[f[2]] = time.Unix(exp, 0)
	t.queue = append(t.queue, f[2]+" "+f[1]+"\n")
	t.queued++
	seq := t.queued
	t.mu.Unlock()
	if err := t.commit(seq); err != nil {
		// Still marked used here: the ticket is spent either way.
		return fmt.Errorf("recording the ticket's use: %w", err)
	}
	return nil
}

// loadUsed reads UsedFile once, and rewrites it without the expired
// entries. A file that exists but cannot be read fails every redemption
// rather than forgetting which tickets were spent. Call it with mu held.
func (t *Tickets) loadUsed() error {
	if t.used == nil {
		t.used = map[string]time.Time{}
	}
	if t.loaded || t.UsedFile == "" {
		return nil
	}
	b, err := os.ReadFile(t.UsedFile)
	if errors.Is(err, fs.ErrNotExist) {
		t.loaded = true
		return nil
	}
	if err != nil {
		return fmt.Errorf("spent tickets: %w", err)
	}
	used := map[string]time.Time{}
	if bytes.HasPrefix(bytes.TrimSpace(b), []byte("{")) {
		// The format before the append-only log.
		if err := json.Unmarshal(b, &used); err != nil {
			return fmt.Errorf("spent tickets: %s: %w", t.UsedFile, err)
		}
	} else {
		for i, line := range strings.Split(string(b), "\n") {
			if line == "" {
				continue
			}
			nonce, exp, ok := strings.Cut(line, " ")
			e, err := strconv.ParseInt(exp, 10, 64)
			if !ok || err != nil {
				return fmt.Errorf("spent tickets: %s line %d is malformed", t.UsedFile, i+1)
			}
			used[nonce] = time.Unix(e, 0)
		}
	}
	now := t.now()
	for n, e := range used {
		if !now.After(e) {
			t.used[n] = e
		}
	}
	if err := t.rewrite(); err != nil {
		return fmt.Errorf("spent tickets: %w", err)
	}
	t.loaded = true
	return nil
}

// rewrite replaces UsedFile with the live entries. Call it with mu held.
func (t *Tickets) rewrite() error {
	var b strings.Builder
	for n, e := range t.used {
		fmt.Fprintf(&b, "%s %d\n", n, e.Unix())
	}
	tmp, err := os.CreateTemp(filepath.Dir(t.UsedFile), "."+filepath.Base(t.UsedFile)+"-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.WriteString(b.String()); err != nil {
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
	t.appended = 0
	return os.Rename(tmp.Name(), t.UsedFile)
}

// commit returns once redemption seq is on disk. Redemptions waiting
// together share one append and one fsync (group commit), and the file
// is appended to, not rewritten, so a thousand nodes enrolling at once
// cost a handful of small writes. Issue and Arm never wait on the disk.
func (t *Tickets) commit(seq uint64) error {
	if t.UsedFile == "" {
		return nil
	}
	t.cmu.Lock()
	defer t.cmu.Unlock()
	if t.written == nil {
		t.written = sync.NewCond(&t.cmu)
	}
	start := t.finished
	for {
		switch {
		case t.saved >= seq:
			return nil
		case t.finished != start && t.lastErr != nil && t.lastUpto >= seq:
			return t.lastErr
		case !t.saving:
			t.saving = true
			t.cmu.Unlock()
			upto, err := t.flush()
			t.cmu.Lock()
			t.saving = false
			t.finished++
			t.lastUpto, t.lastErr = upto, err
			if err == nil {
				t.saved = max(t.saved, upto)
			}
			t.written.Broadcast()
		default:
			t.written.Wait()
		}
	}
}

// flush appends the queued redemptions, compacting the file when it has
// collected many expired entries.
func (t *Tickets) flush() (uint64, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	lines, upto := t.queue, t.queued
	t.queue = nil
	if len(lines) == 0 {
		return upto, nil
	}
	t.appended += len(lines)
	if t.appended > 4096 && t.appended > 2*len(t.used) {
		now := t.now()
		for n, e := range t.used {
			if now.After(e) {
				delete(t.used, n)
			}
		}
		return upto, t.rewrite()
	}
	f, err := os.OpenFile(t.UsedFile, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return upto, err
	}
	if _, err := f.WriteString(strings.Join(lines, "")); err != nil {
		f.Close()
		return upto, err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return upto, err
	}
	return upto, f.Close()
}
