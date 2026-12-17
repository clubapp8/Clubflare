package main

import (
	"bufio"
	"io"
	"net"
	"net/http"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestKeepaliveAndWarmFromClampAndDefaults(t *testing.T) {
	if keepaliveFrom(Config{}) != 0 || warmFrom(Config{}) != 0 {
		t.Fatal("absent fields must mean off")
	}
	for in, want := range map[int]time.Duration{-3: 0, 0: 0, 1: 5 * time.Second, 30: 30 * time.Second, 9999: 120 * time.Second} {
		if got := keepaliveFrom(Config{Keepalive: in}); got != want {
			t.Errorf("keepalive %d: got %v want %v", in, got, want)
		}
	}
	for in, want := range map[int]int{-1: 0, 0: 0, 1: 1, 2: 2, 50: 2} {
		if got := warmFrom(Config{Warm: in}); got != want {
			t.Errorf("warm %d: got %d want %d", in, got, want)
		}
	}
}

func TestPingFrameIsMaskedEmptyPing(t *testing.T) {
	f := pingFrame()
	if len(f) != 6 || f[0] != 0x89 || f[1] != 0x80 {
		t.Fatalf("bad ping frame % x", f)
	}
}

// collect reads ping frames from c and counts them.
func countPings(c net.Conn, n *atomic.Int32) {
	buf := make([]byte, 6)
	for {
		if _, err := io.ReadFull(c, buf); err != nil {
			return
		}
		if buf[0] == 0x89 {
			n.Add(1)
		}
	}
}

func TestKeepalivePingsOnlyWhenIdle(t *testing.T) {
	cl, sv := tcpPair(t)
	var pings atomic.Int32
	go countPings(sv, &pings)
	var last atomic.Int64
	last.Store(time.Now().UnixNano())
	done := make(chan struct{})
	go keepalive(cl, 100*time.Millisecond, &last, done)

	// busy: keep touching `last`, no pings expected
	for i := 0; i < 15; i++ {
		last.Store(time.Now().UnixNano())
		time.Sleep(20 * time.Millisecond)
	}
	if n := pings.Load(); n != 0 {
		t.Fatalf("busy tunnel was pinged %d times", n)
	}
	// idle for ~600 ms: pings must appear, but no more often than every/2 = 50 ms
	time.Sleep(600 * time.Millisecond)
	n := pings.Load()
	if n < 3 || n > 13 {
		t.Fatalf("idle tunnel got %d pings in 600 ms (want roughly 6..12)", n)
	}
	close(done)
	time.Sleep(150 * time.Millisecond)
	after := pings.Load()
	time.Sleep(200 * time.Millisecond)
	if pings.Load() != after {
		t.Error("keepalive kept pinging after done was closed")
	}
}

func TestKeepaliveStopsWhenWriteFails(t *testing.T) {
	cl, sv := tcpPair(t)
	sv.Close()
	cl.Close()
	var last atomic.Int64
	ended := make(chan struct{})
	go func() { keepalive(cl, 20*time.Millisecond, &last, make(chan struct{})); close(ended) }()
	select {
	case <-ended:
	case <-time.After(2 * time.Second):
		t.Fatal("keepalive did not return after a failed write")
	}
}

// poolWorker accepts WebSocket upgrades forever and reports each accepted connection.
func poolWorker(t *testing.T) (addr string, accepted chan net.Conn, upgrades *atomic.Int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	accepted = make(chan net.Conn, 16)
	upgrades = new(atomic.Int32)
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err != nil {
					c.Close()
					return
				}
				c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
				upgrades.Add(1)
				accepted <- c
			}()
		}
	}()
	return l.Addr().String(), accepted, upgrades
}

// resetPicker clears the shared IP memory in place (background fills from earlier tests may still be
// dialing, so the pointer itself must not be replaced).
func resetPicker() {
	picker.mu.Lock()
	picker.good, picker.bad = "", map[string]time.Time{}
	picker.mu.Unlock()
}

func newTestPool() *warmPool { return &warmPool{dialer: dial} }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if ok() {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("timed out waiting for %s", what)
}

func readyCount(p *warmPool) int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.ready)
}

func TestWarmOffNeverDials(t *testing.T) {
	resetPicker()
	addr, _, upgrades := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true}
	if _, _, ok := p.take(cfg); ok {
		t.Fatal("take must miss when warm is off")
	}
	p.maintain(cfg, true)
	time.Sleep(100 * time.Millisecond)
	if upgrades.Load() != 0 {
		t.Fatalf("warm off but %d connections were made", upgrades.Load())
	}
}

func TestWarmPoolFillsAndServesReadyConnection(t *testing.T) {
	resetPicker()
	addr, accepted, upgrades := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 2}

	if _, _, ok := p.take(cfg); ok { // first call: nothing ready yet, but it starts the fill
		t.Fatal("empty pool must miss")
	}
	waitFor(t, "two warm connections", func() bool { return readyCount(p) == 2 })
	if upgrades.Load() != 2 {
		t.Fatalf("expected 2 upgrades, got %d", upgrades.Load())
	}

	conn, _, ok := p.take(cfg)
	if !ok {
		t.Fatal("expected a warm connection")
	}
	defer conn.Close()
	for i := 0; i < 2; i++ {
		defer (<-accepted).Close()
	}
	waitFor(t, "pool refilled to 2", func() bool { return readyCount(p) == 2 })
	if upgrades.Load() != 3 {
		t.Fatalf("expected a third upgrade for the refill, got %d", upgrades.Load())
	}
}

func TestWarmConnectionIsUsable(t *testing.T) {
	resetPicker()
	addr, accepted, _ := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 1}
	p.take(cfg)
	waitFor(t, "a warm connection", func() bool { return readyCount(p) == 1 })
	srv := <-accepted
	defer srv.Close()
	conn, br, ok := p.take(cfg)
	if !ok {
		t.Fatal("expected a warm connection")
	}
	defer conn.Close()
	srv.Write(serverFrame(2, []byte("hello")))
	got, err := readFrame(br)
	if err != nil || string(got) != "hello" {
		t.Fatalf("read %q, %v", got, err)
	}
	if err := writeFrame(conn, []byte("x")); err != nil {
		t.Fatal(err)
	}
}

func TestWarmDropsDeadConnection(t *testing.T) {
	resetPicker()
	addr, accepted, _ := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 1}
	p.take(cfg)
	waitFor(t, "a warm connection", func() bool { return readyCount(p) == 1 })
	(<-accepted).Close() // the server hangs up on the idle connection
	time.Sleep(50 * time.Millisecond)
	if _, _, ok := p.take(cfg); ok {
		t.Fatal("a closed warm connection must not be handed out")
	}
}

func TestWarmDropsExpiredConnection(t *testing.T) {
	resetPicker()
	addr, accepted, _ := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 1}
	p.take(cfg)
	waitFor(t, "a warm connection", func() bool { return readyCount(p) == 1 })
	defer func() { (<-accepted).Close() }()
	p.mu.Lock()
	p.ready[0].at = time.Now().Add(-2 * warmMaxAge)
	p.mu.Unlock()
	if _, _, ok := p.take(cfg); ok {
		t.Fatal("an expired warm connection must not be handed out")
	}
}

func TestWarmProfileChangeResetsPool(t *testing.T) {
	resetPicker()
	addr, _, _ := poolWorker(t)
	p := newTestPool()
	a := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 1}
	p.take(a)
	waitFor(t, "a warm connection", func() bool { return readyCount(p) == 1 })
	b := a
	b.Exits, b.Exit = map[string]string{"de": "1.2.3.4"}, "de" // different proxyip = different upgrade request
	if _, _, ok := p.take(b); ok {
		t.Fatal("a connection made for another exit must not be reused")
	}
	// UUID is not part of the key
	c := b
	c.UUID = "00000000-0000-0000-0000-000000000000"
	if warmKey(b) != warmKey(c) {
		t.Fatal("UUID must not change the warm key")
	}
}

func TestWarmMaintainRefillsOnlyAfterRecentUse(t *testing.T) {
	resetPicker()
	addr, accepted, upgrades := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 1}
	p.mu.Lock()
	p.key = warmKey(cfg)
	p.mu.Unlock()

	p.maintain(cfg, true) // never used: stays empty, costs no Worker request
	time.Sleep(100 * time.Millisecond)
	if upgrades.Load() != 0 {
		t.Fatal("an unused tunnel must not warm connections")
	}

	p.mu.Lock()
	p.used = time.Now()
	p.mu.Unlock()
	p.maintain(cfg, true)
	waitFor(t, "refill after use", func() bool { return readyCount(p) == 1 })
	<-accepted

	p.mu.Lock()
	p.used = time.Now().Add(-2 * warmIdle)
	p.ready[0].at = time.Now().Add(-2 * warmMaxAge)
	p.mu.Unlock()
	p.maintain(cfg, true) // stale one is dropped and, being idle, not replaced
	time.Sleep(100 * time.Millisecond)
	if readyCount(p) != 0 || upgrades.Load() != 1 {
		t.Fatalf("idle pool should be empty (ready=%d upgrades=%d)", readyCount(p), upgrades.Load())
	}

	p.maintain(cfg, false) // no active profile
}

func TestWarmFillNeverExceedsWantedUnderConcurrency(t *testing.T) {
	resetPicker()
	addr, _, upgrades := poolWorker(t)
	p := newTestPool()
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, Warm: 2}
	p.mu.Lock()
	p.key = warmKey(cfg)
	p.mu.Unlock()
	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() { defer wg.Done(); p.fill(cfg) }()
	}
	wg.Wait()
	waitFor(t, "pool full", func() bool { return readyCount(p) == 2 })
	time.Sleep(100 * time.Millisecond)
	if upgrades.Load() != 2 || readyCount(p) != 2 {
		t.Fatalf("upgrades=%d ready=%d, want 2/2", upgrades.Load(), readyCount(p))
	}
}

// socksOpen performs a SOCKS5 CONNECT on app and returns once the tunnel is established.
func socksOpen(t *testing.T, app net.Conn) {
	t.Helper()
	app.Write([]byte{5, 1, 0})
	greet := make([]byte, 2)
	io.ReadFull(app, greet)
	app.Write([]byte{5, 1, 0, 1, 1, 2, 3, 4, 0, 80})
	reply := make([]byte, 10)
	app.SetReadDeadline(time.Now().Add(3 * time.Second))
	if _, err := io.ReadFull(app, reply); err != nil || reply[1] != 0 {
		t.Fatalf("socks reply %v, %v", reply, err)
	}
}

// relayOnce checks the VLESS header and one request/response round trip over the worker side srv.
func relayOnce(t *testing.T, app, srv net.Conn) {
	t.Helper()
	br := bufio.NewReader(srv)
	srv.SetReadDeadline(time.Now().Add(3 * time.Second))
	hdr, err := parseClientFrame(br)
	if err != nil || len(hdr) < 19 || hdr[0] != 0 {
		t.Fatalf("VLESS header %v, %v", hdr, err)
	}
	app.Write([]byte("ping-me"))
	if got, err := parseClientFrame(br); err != nil || string(got) != "ping-me" {
		t.Fatalf("worker got %q, %v", got, err)
	}
	srv.Write(serverFrame(2, []byte{0, 0, 'p', 'o', 'n', 'g'}))
	got := make([]byte, 4)
	if _, err := io.ReadFull(app, got); err != nil || string(got) != "pong" {
		t.Fatalf("relay got %q, %v", got, err)
	}
}

const testUUID = "00000000-0000-0000-0000-000000000001"

// handle() with keepalive on: traffic still relays unchanged.
func TestHandleRelaysWithKeepaliveOn(t *testing.T) {
	resetPicker()
	warm = newTestPool()
	addr, accepted, _ := poolWorker(t)
	s := &Store{Active: "p", Profiles: map[string]Config{"p": {
		Host: "w", CleanIPs: []string{addr}, Plain: true, UUID: testUUID, Keepalive: 5}}}
	app, appSrv := tcpPair(t)
	go handle(s, appSrv)
	socksOpen(t, app)
	srv := <-accepted
	defer srv.Close()
	relayOnce(t, app, srv)
}

// handle() with warm on: a ready connection carries the session (no new dial for it) and the pool refills.
func TestHandleUsesWarmConnection(t *testing.T) {
	resetPicker()
	warm = newTestPool()
	addr, accepted, upgrades := poolWorker(t)
	cfg := Config{Host: "w", CleanIPs: []string{addr}, Plain: true, UUID: testUUID, Warm: 1}
	s := &Store{Active: "p", Profiles: map[string]Config{"p": cfg}}
	warm.take(cfg) // starts the first fill
	waitFor(t, "a warm connection", func() bool { return readyCount(warm) == 1 })
	warmSrv := <-accepted
	defer warmSrv.Close()

	app, appSrv := tcpPair(t)
	go handle(s, appSrv)
	socksOpen(t, app)
	relayOnce(t, app, warmSrv) // the header and data arrive on the connection that was already open
	waitFor(t, "pool refilled", func() bool { return readyCount(warm) == 1 && upgrades.Load() == 2 })
	(<-accepted).Close()
}

// parseClientFrame reads one masked client frame (payload < 126 bytes) and returns its payload.
func parseClientFrame(br *bufio.Reader) ([]byte, error) {
	var h [2]byte
	if _, err := io.ReadFull(br, h[:]); err != nil {
		return nil, err
	}
	rest := make([]byte, 4+int(h[1]&0x7f))
	if _, err := io.ReadFull(br, rest); err != nil {
		return nil, err
	}
	return unmask(rest), nil
}

// unmask decodes a masked client payload given as mask(4) + data.
func unmask(b []byte) []byte {
	out := make([]byte, len(b)-4)
	for i := range out {
		out[i] = b[4+i] ^ b[i%4]
	}
	return out
}
