package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// tcpPair returns two connected loopback sockets (buffered, unlike net.Pipe).
func tcpPair(t *testing.T) (client, server net.Conn) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	ch := make(chan net.Conn, 1)
	go func() { c, _ := l.Accept(); ch <- c }()
	client, err = net.Dial("tcp", l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	server = <-ch
	t.Cleanup(func() { client.Close(); server.Close() })
	return
}

func runSocks(t *testing.T, req []byte) ([]byte, error) {
	t.Helper()
	cl, sv := tcpPair(t)
	cl.Write(req)
	cl.(*net.TCPConn).CloseWrite()
	return socks5(sv)
}

func TestSocks5(t *testing.T) {
	greet := []byte{5, 1, 0}
	cases := []struct {
		name string
		req  []byte
		want []byte // nil = error expected
	}{
		{"ipv4", append(append([]byte{}, greet...), 5, 1, 0, 1, 1, 2, 3, 4, 0x01, 0xbb), []byte{0x01, 0xbb, 1, 1, 2, 3, 4}},
		{"ipv6", append(append(append([]byte{}, greet...), 5, 1, 0, 4), append(bytes.Repeat([]byte{0x20}, 16), 0, 80)...), append([]byte{0, 80, 3}, bytes.Repeat([]byte{0x20}, 16)...)},
		{"domain", append(append([]byte{}, greet...), append([]byte{5, 1, 0, 3, 11}, append([]byte("example.com"), 0, 80)...)...), append([]byte{0, 80, 2, 11}, []byte("example.com")...)},
		{"bind rejected", append(append([]byte{}, greet...), 5, 2, 0, 1, 1, 2, 3, 4, 0, 80), nil},
		{"bad address type", append(append([]byte{}, greet...), 5, 1, 0, 9, 0, 0), nil},
		{"not socks5", []byte{4, 1, 0}, nil},
		{"truncated", append(append([]byte{}, greet...), 5, 1, 0, 1, 1, 2), nil},
	}
	for _, c := range cases {
		got, err := runSocks(t, c.req)
		if c.want == nil {
			if err == nil {
				t.Errorf("%s: expected error, got %v", c.name, got)
			}
			continue
		}
		if err != nil || !bytes.Equal(got, c.want) {
			t.Errorf("%s: got %v, %v; want %v", c.name, got, err, c.want)
		}
	}
}

// serverFrame builds an unmasked (server to client) frame.
func serverFrame(op byte, p []byte) []byte {
	h := []byte{0x80 | op}
	switch {
	case len(p) < 126:
		h = append(h, byte(len(p)))
	case len(p) < 65536:
		h = binary.BigEndian.AppendUint16(append(h, 126), uint16(len(p)))
	default:
		h = binary.BigEndian.AppendUint64(append(h, 127), uint64(len(p)))
	}
	return append(h, p...)
}

// parseMasked decodes a client frame produced by writeFrame.
func parseMasked(t *testing.T, b []byte) []byte {
	t.Helper()
	if b[0] != 0x82 || b[1]&0x80 == 0 {
		t.Fatalf("bad header % x", b[:2])
	}
	n, i := int(b[1]&0x7f), 2
	if n == 126 {
		n, i = int(binary.BigEndian.Uint16(b[2:])), 4
	}
	m := b[i : i+4]
	out := make([]byte, n)
	for k := range out {
		out[k] = b[i+4+k] ^ m[k%4]
	}
	if len(b) != i+4+n {
		t.Fatalf("frame length %d, want %d", len(b), i+4+n)
	}
	return out
}

func TestWriteFrameMaskedRoundTrip(t *testing.T) {
	for _, size := range []int{0, 1, 125, 126, 1000, 16 << 10} {
		p := bytes.Repeat([]byte{0xAB, 0xCD, 0x01}, size)[:size]
		var buf bytes.Buffer
		if err := writeFrame(&buf, p); err != nil {
			t.Fatal(err)
		}
		if got := parseMasked(t, buf.Bytes()); !bytes.Equal(got, p) {
			t.Errorf("size %d: payload mismatch", size)
		}
	}
}

func TestWriteFrameIsSingleWrite(t *testing.T) {
	cw := &countWriter{}
	writeFrame(cw, make([]byte, 5000))
	if cw.n != 1 {
		t.Errorf("writeFrame used %d writes, want 1", cw.n)
	}
}

func TestReadFrame(t *testing.T) {
	big := bytes.Repeat([]byte{7}, 70000)
	var in bytes.Buffer
	in.Write(serverFrame(9, []byte("ping"))) // ignored
	in.Write(serverFrame(2, []byte("hello")))
	in.Write(serverFrame(2, bytes.Repeat([]byte{1}, 300))) // 16-bit length
	in.Write(serverFrame(2, big))                          // 64-bit length
	in.Write(serverFrame(8, nil))                          // close
	r := bufio.NewReader(&in)
	if p, err := readFrame(r); err != nil || string(p) != "hello" {
		t.Fatalf("got %q, %v", p, err)
	}
	if p, err := readFrame(r); err != nil || len(p) != 300 {
		t.Fatalf("got %d, %v", len(p), err)
	}
	if p, err := readFrame(r); err != nil || !bytes.Equal(p, big) {
		t.Fatalf("big frame: %d, %v", len(p), err)
	}
	if _, err := readFrame(r); err != io.EOF {
		t.Fatalf("close frame: got %v, want EOF", err)
	}
}

func TestReadFrameTooLarge(t *testing.T) {
	h := binary.BigEndian.AppendUint64([]byte{0x82, 127}, 5<<20)
	if _, err := readFrame(bufio.NewReader(bytes.NewReader(h))); err == nil {
		t.Fatal("expected error for oversized frame")
	}
}

type countWriter struct{ n int }

func (c *countWriter) Write(p []byte) (int, error) { c.n++; return len(p), nil }

// recConn records each Write call.
type recConn struct {
	net.Conn
	writes [][]byte
}

func (r *recConn) Write(p []byte) (int, error) {
	r.writes = append(r.writes, append([]byte(nil), p...))
	return len(p), nil
}

func TestFragConnSplitsOnlyFirstWrite(t *testing.T) {
	rc := &recConn{}
	f := &fragConn{Conn: rc}
	hello := bytes.Repeat([]byte{1}, 100)
	if n, err := f.Write(hello); n != 100 || err != nil {
		t.Fatalf("first write: %d, %v", n, err)
	}
	if len(rc.writes) != 3 || len(rc.writes[0]) != 40 || len(rc.writes[1]) != 40 || len(rc.writes[2]) != 20 {
		t.Fatalf("first write pieces: %d", len(rc.writes))
	}
	f.Write(make([]byte, 100))
	if len(rc.writes) != 4 || len(rc.writes[3]) != 100 {
		t.Fatalf("second write must pass through whole, got %d writes", len(rc.writes))
	}
}

// fakeWorker accepts one WebSocket upgrade and then runs fn on the connection.
func fakeWorker(t *testing.T, status string, fn func(net.Conn, *bufio.Reader, *http.Request)) string {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	go func() {
		c, err := l.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		br := bufio.NewReader(c)
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		c.Write([]byte("HTTP/1.1 " + status + "\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
		if fn != nil {
			fn(c, br, req)
		}
	}()
	return l.Addr().String()
}

func TestDialPlain(t *testing.T) {
	picker = &ipMemory{bad: map[string]time.Time{}}
	got := make(chan *http.Request, 1)
	addr := fakeWorker(t, "101 Switching Protocols", func(c net.Conn, br *bufio.Reader, req *http.Request) {
		got <- req
		c.Write(serverFrame(2, []byte{0, 0, 'o', 'k'}))
	})
	cfg := Config{Host: "w.example.dev", CleanIPs: []string{addr}, Plain: true,
		Exits: map[string]string{"de": "1.2.3.4"}, Exit: "de"}
	conn, br, err := dial(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	req := <-got
	if req.Host != "w.example.dev" || !strings.EqualFold(req.Header.Get("Upgrade"), "websocket") ||
		req.Header.Get("Sec-WebSocket-Key") == "" || req.URL.Query().Get("proxyip") != "1.2.3.4" {
		t.Errorf("unexpected request: host=%q url=%v hdr=%v", req.Host, req.URL, req.Header)
	}
	p, err := readFrame(br)
	if err != nil || string(p) != "\x00\x00ok" {
		t.Errorf("payload %q, %v", p, err)
	}
}

func TestDialFallsThroughToNextIP(t *testing.T) {
	picker = &ipMemory{bad: map[string]time.Time{}}
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close() // nothing listens here any more
	bad := fakeWorker(t, "403 Forbidden", nil)
	good := fakeWorker(t, "101 Switching Protocols", nil)
	conn, _, err := dial(Config{Host: "h", CleanIPs: []string{deadAddr, bad, good}, Plain: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
}

func TestDialAllFail(t *testing.T) {
	picker = &ipMemory{bad: map[string]time.Time{}}
	bad := fakeWorker(t, "403 Forbidden", nil)
	done := make(chan error, 1)
	go func() { _, _, err := dial(Config{Host: "h", CleanIPs: []string{bad}, Plain: true}); done <- err }()
	select {
	case err := <-done:
		if err == nil || !strings.Contains(err.Error(), "403") {
			t.Errorf("got %v", err)
		}
	case <-time.After(15 * time.Second):
		t.Fatal("dial hung")
	}
}

func TestPickerOrder(t *testing.T) {
	m := &ipMemory{bad: map[string]time.Time{}}
	ips := []string{"a", "b", "c", "d"}
	m.succeeded("c")
	m.failed("a")
	if got := strings.Join(m.order(ips), ""); got != "cbda" {
		t.Errorf("order = %s, want cbda", got)
	}
	m.failed("c") // last good fails: forgotten and penalised
	if got := strings.Join(m.order(ips), ""); got != "bdac" && got != "bdca" {
		t.Errorf("order after failure = %s", got)
	}
	m.mu.Lock()
	m.bad["a"] = time.Now().Add(-time.Second) // penalty expired
	m.mu.Unlock()
	if got := m.order(ips)[0]; got != "a" {
		t.Errorf("expired penalty should return a to the front, got %s", got)
	}
}

// blackhole accepts TCP connections and never answers.
func blackhole(t *testing.T) (string, *int32) {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var n int32
	var held []net.Conn
	var mu sync.Mutex
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			atomic.AddInt32(&n, 1)
			mu.Lock()
			held = append(held, c)
			mu.Unlock()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		mu.Lock()
		for _, c := range held {
			c.Close()
		}
		mu.Unlock()
	})
	return l.Addr().String(), &n
}

func TestDialRacePassesDeadFirstIP(t *testing.T) {
	picker = &ipMemory{bad: map[string]time.Time{}}
	hole, _ := blackhole(t)
	good := fakeWorker(t, "101 Switching Protocols", nil)
	start := time.Now()
	conn, _, err := dial(Config{Host: "h", CleanIPs: []string{hole, good}, Plain: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("dial took %v; the race should bypass an unresponsive first IP", d)
	}
}

func TestDialRemembersGoodIP(t *testing.T) {
	picker = &ipMemory{bad: map[string]time.Time{}}
	hole, hits := blackhole(t)
	good := fakeWorker(t, "101 Switching Protocols", nil)
	conn, _, err := dial(Config{Host: "h", CleanIPs: []string{hole, good}, Plain: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if picker.good != good {
		t.Fatalf("good = %q, want %q", picker.good, good)
	}
	// Next dial: the remembered IP goes first and answers at once, so the black hole is never contacted.
	// (fakeWorker serves one connection, so start a persistent worker on the same address.)
	picker.mu.Lock()
	picker.good = ""
	picker.mu.Unlock()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				br := bufio.NewReader(c)
				if _, err := http.ReadRequest(br); err == nil {
					c.Write([]byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"))
					io.Copy(io.Discard, br)
				}
			}()
		}
	}()
	persistent := l.Addr().String()
	picker.succeeded(persistent)
	base := atomic.LoadInt32(hits)
	for i := 0; i < 3; i++ {
		start := time.Now()
		conn, _, err := dial(Config{Host: "h", CleanIPs: []string{hole, persistent}, Plain: true})
		if err != nil {
			t.Fatal(err)
		}
		conn.Close()
		if d := time.Since(start); d > 200*time.Millisecond {
			t.Errorf("dial %d took %v with a remembered good IP", i, d)
		}
	}
	if got := atomic.LoadInt32(hits); got != base {
		t.Errorf("dead IP was contacted %d more times", got-base)
	}
}

func TestDialPenalisesRefusedIP(t *testing.T) {
	picker = &ipMemory{bad: map[string]time.Time{}}
	dead, _ := net.Listen("tcp", "127.0.0.1:0")
	deadAddr := dead.Addr().String()
	dead.Close()
	good := fakeWorker(t, "101 Switching Protocols", nil)
	conn, _, err := dial(Config{Host: "h", CleanIPs: []string{deadAddr, good}, Plain: true})
	if err != nil {
		t.Fatal(err)
	}
	conn.Close()
	if got := picker.order([]string{deadAddr, good}); got[0] != good {
		t.Errorf("order = %v, refused IP should be last", got)
	}
}

// helloFor returns the first TLS record a real crypto/tls client writes for the given server name.
func helloFor(t *testing.T, name string) []byte {
	t.Helper()
	rc := &stopConn{}
	// X25519 only keeps the hello small (newer Go adds a ~1.2 KB post-quantum key share).
	tls.Client(rc, &tls.Config{ServerName: name, NextProtos: []string{"http/1.1"}, CurvePreferences: []tls.CurveID{tls.X25519}}).Handshake()
	if len(rc.first) == 0 {
		t.Fatal("no ClientHello captured")
	}
	return rc.first
}

// stopConn records the first write and then fails it, which aborts the handshake.
type stopConn struct {
	net.Conn
	first []byte
}

func (s *stopConn) Write(p []byte) (int, error) {
	s.first = append([]byte(nil), p...)
	return 0, errors.New("stop")
}
func (s *stopConn) Read([]byte) (int, error)         { return 0, errors.New("stop") }
func (s *stopConn) Close() error                     { return nil }
func (s *stopConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (s *stopConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (s *stopConn) SetDeadline(time.Time) error      { return nil }
func (s *stopConn) SetReadDeadline(time.Time) error  { return nil }
func (s *stopConn) SetWriteDeadline(time.Time) error { return nil }

func TestFragParamsDefaultsMatchOldBehavior(t *testing.T) {
	if got := fragParamsFrom(Config{}); got != defaultFrag {
		t.Fatalf("%+v", got)
	}
	if defaultFrag.lenMin != 40 || defaultFrag.lenMax != 40 || defaultFrag.ivMin != 5 || defaultFrag.ivMax != 5 {
		t.Fatalf("%+v", defaultFrag)
	}
}

func TestFragParamsClampAndIgnoreBadInput(t *testing.T) {
	got := fragParamsFrom(Config{FragLen: []int{900000, -5}, FragInterval: []int{50, 10}, FragMode: "sni"})
	if got.lenMin != 1 || got.lenMax != 1000 || got.ivMin != 10 || got.ivMax != 50 || got.mode != "sni" {
		t.Fatalf("%+v", got)
	}
	// wrong list length or unknown mode keeps the defaults
	if got := fragParamsFrom(Config{FragLen: []int{10}, FragInterval: []int{1, 2, 3}, FragMode: "nope"}); got != defaultFrag {
		t.Fatalf("%+v", got)
	}
	// 0 ms is allowed (no delay), 0 bytes is not
	if got := fragParamsFrom(Config{FragLen: []int{0, 0}, FragInterval: []int{0, 0}}); got.lenMin != 1 || got.ivMax != 0 {
		t.Fatalf("%+v", got)
	}
}

func TestFragConnRandomRanges(t *testing.T) {
	rc := &recConn{}
	f := &fragConn{Conn: rc, p: &fragParams{lenMin: 10, lenMax: 30, mode: "first"}}
	hello := bytes.Repeat([]byte{7}, 500)
	if n, err := f.Write(hello); n != 500 || err != nil {
		t.Fatalf("%d %v", n, err)
	}
	var all []byte
	for i, w := range rc.writes {
		if len(w) < 1 || len(w) > 30 || (len(w) < 10 && i != len(rc.writes)-1) {
			t.Fatalf("piece %d has length %d", i, len(w))
		}
		all = append(all, w...)
	}
	if !bytes.Equal(all, hello) {
		t.Fatal("pieces do not rebuild the hello")
	}
}

func TestSNISpanOnRealClientHello(t *testing.T) {
	for _, name := range []string{"a.b", "my-worker.example.workers.dev"} {
		h := helloFor(t, name)
		off, n, ok := sniSpan(h)
		if !ok || string(h[off:off+n]) != name {
			t.Fatalf("%q: off=%d n=%d ok=%v", name, off, n, ok)
		}
	}
}

func TestSNISpanRejectsGarbage(t *testing.T) {
	h := helloFor(t, "x.example.com")
	for _, bad := range [][]byte{nil, {0x16}, bytes.Repeat([]byte{0}, 80), h[:60], h[:len(h)-30]} {
		if _, _, ok := sniSpan(bad); ok {
			t.Fatalf("accepted %d bytes", len(bad))
		}
	}
	h[0] = 0x17 // not a handshake record
	if _, _, ok := sniSpan(h); ok {
		t.Fatal("accepted non-handshake record")
	}
}

func TestFragConnSNIModeCutsInsideServerName(t *testing.T) {
	const name = "my-worker.example.workers.dev"
	h := helloFor(t, name)
	off, n, _ := sniSpan(h)
	rc := &recConn{}
	f := &fragConn{Conn: rc, p: &fragParams{lenMin: 1000, lenMax: 1000, mode: "sni"}}
	if w, err := f.Write(h); w != len(h) || err != nil {
		t.Fatalf("%d %v", w, err)
	}
	// big pieces, so the only cut is the one inside the name: exactly two writes
	if len(rc.writes) != 2 {
		t.Fatalf("got %d writes", len(rc.writes))
	}
	if cut := len(rc.writes[0]); cut <= off || cut >= off+n {
		t.Fatalf("cut at %d is not inside the name (%d..%d)", cut, off, off+n)
	}
	if !bytes.Equal(append(append([]byte(nil), rc.writes[0]...), rc.writes[1]...), h) {
		t.Fatal("pieces do not rebuild the hello")
	}
	for _, w := range rc.writes {
		if bytes.Contains(w, []byte(name)) {
			t.Fatal("a single piece still holds the whole server name")
		}
	}
}

func TestFragConnSNIModeFallsBackOnNonTLS(t *testing.T) {
	rc := &recConn{}
	f := &fragConn{Conn: rc, p: &fragParams{lenMin: 40, lenMax: 40, mode: "sni"}}
	f.Write(bytes.Repeat([]byte{1}, 100))
	if len(rc.writes) != 3 || len(rc.writes[0]) != 40 {
		t.Fatalf("%d writes", len(rc.writes))
	}
}

func TestTLSConfigDefaults(t *testing.T) {
	cfg, err := tlsConfigFor(Config{Host: "w.example.workers.dev"})
	if err != nil || cfg.ServerName != "w.example.workers.dev" || cfg.InsecureSkipVerify || cfg.VerifyConnection != nil ||
		len(cfg.NextProtos) != 1 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("%+v %v", cfg, err)
	}
	// SNI equal to host (any case) is not an override
	if cfg, _ := tlsConfigFor(Config{Host: "w.example.workers.dev", SNI: " W.Example.workers.dev "}); cfg.InsecureSkipVerify {
		t.Fatal("same SNI must keep normal verification")
	}
}

func TestTLSConfigSNIOverrideSendsSNIButVerifiesHost(t *testing.T) {
	c := Config{Host: "w.example.workers.dev", SNI: "front.example.com", ALPN: []string{" http/1.1 ", "foo"}}
	cfg, err := tlsConfigFor(c)
	if err != nil || cfg.ServerName != "front.example.com" || !cfg.InsecureSkipVerify || cfg.VerifyConnection == nil ||
		len(cfg.NextProtos) != 2 || cfg.NextProtos[0] != "http/1.1" {
		t.Fatalf("%+v %v", cfg, err)
	}
	rc := &stopConn{}
	tls.Client(rc, cfg).Handshake()
	off, n, ok := sniSpan(rc.first)
	if !ok || string(rc.first[off:off+n]) != "front.example.com" {
		t.Fatalf("ClientHello carries %q", rc.first)
	}
}

func TestTLSConfigRejectsBadValues(t *testing.T) {
	for _, c := range []Config{
		{Host: "h.example", SNI: "1.2.3.4"},
		{Host: "h.example", SNI: "bad host"},
		{Host: "h.example", SNI: "https://x.example"},
		{Host: "h.example", ALPN: []string{""}},
		{Host: "h.example", ALPN: []string{"a", "b", "c", "d", "e"}},
	} {
		if _, err := tlsConfigFor(c); err == nil {
			t.Errorf("accepted %+v", c)
		}
	}
}

func TestVerifyAsChecksTheHostNotTheSNI(t *testing.T) {
	srv := httptest.NewTLSServer(http.NotFoundHandler())
	defer srv.Close()
	leaf := srv.Certificate()
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	cs := tls.ConnectionState{PeerCertificates: []*x509.Certificate{leaf}}
	if err := verifyAs("example.com", pool)(cs); err != nil { // the httptest certificate is valid for example.com
		t.Fatalf("valid host rejected: %v", err)
	}
	if err := verifyAs("other.test", pool)(cs); err == nil {
		t.Fatal("certificate accepted for the wrong host")
	}
	if err := verifyAs("example.com", pool)(tls.ConnectionState{}); err == nil {
		t.Fatal("empty chain accepted")
	}
	if err := verifyAs("example.com", x509.NewCertPool())(cs); err == nil {
		t.Fatal("untrusted certificate accepted")
	}
}
