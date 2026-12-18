package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	mrand "math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

func serve(listen string, s *Store) error {
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Printf("READY socks5://%s", l.Addr()) // apps wait for this line
	go warm.run(s)                            // no-op while no profile asks for warm connections
	for {
		conn, err := l.Accept()
		if err != nil {
			return err
		}
		go handle(s, conn)
	}
}

func handle(s *Store, app net.Conn) {
	defer app.Close()
	target, err := socks5(app)
	if err != nil {
		return
	}
	c, ok := s.current()
	if !ok {
		app.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	remote, br, err := connect(c) // a warm connection if the profile has any, else dial
	if err != nil {
		log.Print(err)
		app.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer remote.Close()
	id, err := hex.DecodeString(strings.ReplaceAll(c.UUID, "-", ""))
	if err != nil || len(id) != 16 {
		log.Print("bad uuid")
		return
	}
	head := append(append([]byte{0}, id...), 0, 1)
	if writeFrame(remote, append(head, target...)) != nil {
		return
	}
	app.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	var last atomic.Int64 // time of the latest real traffic, for keepalive
	last.Store(time.Now().UnixNano())
	if every := keepaliveFrom(c); every > 0 {
		done := make(chan struct{})
		defer close(done)
		go keepalive(remote, every, &last, done)
	}
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, err := app.Read(buf)
			if n > 0 {
				last.Store(time.Now().UnixNano())
				if writeFrame(remote, buf[:n]) != nil {
					break
				}
			}
			if err != nil {
				break
			}
		}
		remote.Close()
	}()
	skip := 2 // VLESS response header
	for {
		data, err := readFrame(br)
		if err != nil {
			return
		}
		last.Store(time.Now().UnixNano())
		n := min(skip, len(data))
		skip -= n
		if _, err := app.Write(data[n:]); err != nil {
			return
		}
	}
}

// socks5 reads a CONNECT request and returns it as VLESS "port, type, address".
func socks5(c net.Conn) ([]byte, error) {
	b := make([]byte, 262)
	read := func(n int) error { _, err := io.ReadFull(c, b[:n]); return err }
	if err := read(2); err != nil || b[0] != 5 {
		return nil, errors.New("not socks5")
	}
	if err := read(int(b[1])); err != nil {
		return nil, err
	}
	c.Write([]byte{5, 0})
	if err := read(4); err != nil || b[1] != 1 {
		return nil, errors.New("only CONNECT")
	}
	var typ byte
	var addr []byte
	switch b[3] {
	case 1, 4:
		n := 4
		typ = 1
		if b[3] == 4 {
			n, typ = 16, 3
		}
		if err := read(n); err != nil {
			return nil, err
		}
		addr = append(addr, b[:n]...)
	case 3:
		typ = 2
		if err := read(1); err != nil {
			return nil, err
		}
		n := int(b[0])
		if err := read(n); err != nil {
			return nil, err
		}
		addr = append([]byte{byte(n)}, b[:n]...)
	default:
		return nil, errors.New("bad address")
	}
	if err := read(2); err != nil {
		return nil, err
	}
	return append([]byte{b[0], b[1], typ}, addr...), nil
}

// fragParams tunes fragConn. Lengths are bytes per piece, intervals are milliseconds between pieces;
// each piece draws a random value from its [min,max] range.
type fragParams struct {
	lenMin, lenMax int
	ivMin, ivMax   int
	mode           string // "first" or "sni"
}

// defaultFrag is the original fixed behavior (what a Config without frag_* fields gets).
var defaultFrag = fragParams{lenMin: 40, lenMax: 40, ivMin: 5, ivMax: 5, mode: "first"}

// pair reads a [min,max] list: ok is false unless it has exactly two values. Values are clamped to
// [lo,hi] and swapped if reversed, so a bad config can never make the tunnel stall or loop.
func pair(v []int, lo, hi int) (a, b int, ok bool) {
	if len(v) != 2 {
		return 0, 0, false
	}
	a, b = min(max(v[0], lo), hi), min(max(v[1], lo), hi)
	if a > b {
		a, b = b, a
	}
	return a, b, true
}

// fragParamsFrom builds the parameters from a profile; anything missing keeps the old default.
func fragParamsFrom(c Config) fragParams {
	p := defaultFrag
	if a, b, ok := pair(c.FragLen, 1, 1000); ok {
		p.lenMin, p.lenMax = a, b
	}
	if a, b, ok := pair(c.FragInterval, 0, 1000); ok {
		p.ivMin, p.ivMax = a, b
	}
	if c.FragMode == "sni" {
		p.mode = "sni"
	}
	return p
}

func between(a, b int) int {
	if b <= a {
		return a
	}
	return a + mrand.IntN(b-a+1)
}

// sniSpan finds the server name inside a TLS ClientHello record: its offset and length in hello.
// ok is false for anything that is not a complete, well-formed ClientHello with a host name.
func sniSpan(h []byte) (off, n int, ok bool) {
	// record header (5) + handshake header (4): type 0x16 / 0x01
	if len(h) < 9 || h[0] != 0x16 || h[5] != 0x01 {
		return 0, 0, false
	}
	i := 9 + 2 + 32 // + client version + random
	skip := func(lenBytes int) bool {
		if i+lenBytes > len(h) {
			return false
		}
		l := 0
		for _, c := range h[i : i+lenBytes] {
			l = l<<8 | int(c)
		}
		i += lenBytes + l
		return i <= len(h)
	}
	if !skip(1) || !skip(2) || !skip(1) { // session id, cipher suites, compression
		return 0, 0, false
	}
	if i+2 > len(h) {
		return 0, 0, false
	}
	end := i + 2 + int(binary.BigEndian.Uint16(h[i:]))
	i += 2
	if end > len(h) {
		return 0, 0, false
	}
	for i+4 <= end {
		typ, l := binary.BigEndian.Uint16(h[i:]), int(binary.BigEndian.Uint16(h[i+2:]))
		i += 4
		if i+l > end {
			return 0, 0, false
		}
		if typ == 0 { // server_name: list length (2), name type (1), name length (2), name
			if l < 5 || h[i+2] != 0 {
				return 0, 0, false
			}
			nl := int(binary.BigEndian.Uint16(h[i+3:]))
			if nl == 0 || i+5+nl > i+l {
				return 0, 0, false
			}
			return i + 5, nl, true
		}
		i += l
	}
	return 0, 0, false
}

// fragConn splits the first write (TLS ClientHello) to hide the SNI from simple DPI.
// p == nil means the defaults (40-byte pieces, 5 ms apart). In "sni" mode the hello is first cut in
// the middle of the server name, then each half is cut into pieces; if the SNI cannot be found it
// behaves like "first".
type fragConn struct {
	net.Conn
	done bool
	p    *fragParams
}

func (f *fragConn) Write(p []byte) (int, error) {
	if f.done {
		return f.Conn.Write(p)
	}
	f.done = true
	fp := defaultFrag
	if f.p != nil {
		fp = *f.p
	}
	parts := [][]byte{p}
	if fp.mode == "sni" {
		if off, n, ok := sniSpan(p); ok {
			mid := off + n/2
			parts = [][]byte{p[:mid], p[mid:]}
		}
	}
	total := 0
	for _, part := range parts {
		for len(part) > 0 {
			n := min(len(part), between(fp.lenMin, fp.lenMax))
			w, err := f.Conn.Write(part[:n])
			total += w
			if err != nil {
				return total, err
			}
			part = part[n:]
			if d := between(fp.ivMin, fp.ivMax); d > 0 {
				time.Sleep(time.Duration(d) * time.Millisecond)
			}
		}
	}
	return total, nil
}

// Entry-IP selection: remember the last IP that worked, push IPs that failed to the back for a
// while, and race the first few candidates (happy eyeballs) instead of trying them one by one.
const (
	ipPenalty  = 2 * time.Minute        // how long a failed IP waits at the back of the list
	raceDelay  = 300 * time.Millisecond // head start before the next candidate joins the race
	raceMax    = 3                      // candidates racing at the same time
	connectTTL = 4 * time.Second        // TCP connect timeout per candidate
	upgradeTTL = 8 * time.Second        // TLS + WebSocket upgrade timeout per candidate
)

type ipMemory struct {
	mu   sync.Mutex
	good string
	bad  map[string]time.Time // ip -> penalised until
}

var picker = &ipMemory{bad: map[string]time.Time{}}

// order puts the last good IP first, healthy IPs next, penalised IPs last (still tried if all else fails).
func (m *ipMemory) order(ips []string) []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := time.Now()
	var first, healthy, penalised []string
	for _, ip := range ips {
		switch {
		case ip == m.good && !now.Before(m.bad[ip]):
			first = append(first, ip)
		case now.Before(m.bad[ip]):
			penalised = append(penalised, ip)
		default:
			healthy = append(healthy, ip)
		}
	}
	return append(append(first, healthy...), penalised...)
}

func (m *ipMemory) succeeded(ip string) {
	m.mu.Lock()
	m.good = ip
	delete(m.bad, ip)
	m.mu.Unlock()
}

func (m *ipMemory) failed(ip string) {
	m.mu.Lock()
	m.bad[ip] = time.Now().Add(ipPenalty)
	if m.good == ip {
		m.good = ""
	}
	m.mu.Unlock()
}

type dialResult struct {
	ip   string
	conn net.Conn
	br   *bufio.Reader
	err  error
}

// dial connects through the best entry IP; the first candidate that completes the WebSocket upgrade wins.
func dial(c Config) (net.Conn, *bufio.Reader, error) {
	ips := c.CleanIPs
	if len(ips) == 0 {
		ips = []string{c.Host}
	}
	order := picker.order(ips)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel() // aborts the losers; the winner's connection is unaffected
	ch := make(chan dialResult, len(order))
	next, inflight := 0, 0
	launch := func() {
		ip := order[next]
		next++
		inflight++
		go func() {
			conn, br, err := dialOne(ctx, c, ip)
			ch <- dialResult{ip, conn, br, err}
		}()
	}
	launch()
	timer := time.NewTimer(raceDelay)
	defer timer.Stop()
	rearm := func() {
		if !timer.Stop() {
			select {
			case <-timer.C:
			default:
			}
		}
		timer.Reset(raceDelay)
	}
	var last error
	for inflight > 0 {
		select {
		case r := <-ch:
			inflight--
			if r.err == nil {
				picker.succeeded(r.ip)
				left := inflight
				go func() { // a loser may have finished at the same moment: do not leak it
					for ; left > 0; left-- {
						if x := <-ch; x.err == nil {
							x.conn.Close()
						}
					}
				}()
				return r.conn, r.br, nil
			}
			picker.failed(r.ip)
			last = r.err
			if next < len(order) {
				launch()
				rearm()
			}
		case <-timer.C:
			if next < len(order) && inflight < raceMax {
				launch()
			}
			timer.Reset(raceDelay)
		}
	}
	return nil, nil, last
}

// verifyAs checks the server certificate against host (roots == nil: system roots). It replaces the
// built-in check when the SNI differs from host, because Go would otherwise verify the certificate
// against the SNI name.
func verifyAs(host string, roots *x509.CertPool) func(tls.ConnectionState) error {
	return func(cs tls.ConnectionState) error {
		if len(cs.PeerCertificates) == 0 {
			return errors.New("no server certificate")
		}
		inter := x509.NewCertPool()
		for _, c := range cs.PeerCertificates[1:] {
			inter.AddCert(c)
		}
		_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: host, Roots: roots, Intermediates: inter})
		return err
	}
}

// tlsConfigFor builds the TLS settings: SNI = host and ALPN = http/1.1 unless the profile sets
// `sni` / `alpn`. A different SNI only changes what is sent in the ClientHello; the certificate is
// still verified against host.
func tlsConfigFor(c Config) (*tls.Config, error) {
	alpn := []string{"http/1.1"}
	if len(c.ALPN) > 0 {
		if len(c.ALPN) > 4 {
			return nil, errors.New("alpn: at most 4 protocols")
		}
		alpn = alpn[:0]
		for _, p := range c.ALPN {
			if p = strings.TrimSpace(p); p == "" || len(p) > 255 {
				return nil, errors.New("alpn: empty or too long protocol name")
			}
			alpn = append(alpn, p)
		}
	}
	cfg := &tls.Config{ServerName: c.Host, NextProtos: alpn}
	sni := strings.TrimSpace(c.SNI)
	if sni == "" || strings.EqualFold(sni, c.Host) {
		return cfg, nil
	}
	if len(sni) > 253 || net.ParseIP(sni) != nil || !hostRe.MatchString(sni) {
		return nil, errors.New("sni: must be a host name (not an IP address)")
	}
	cfg.ServerName, cfg.InsecureSkipVerify, cfg.VerifyConnection = sni, true, verifyAs(c.Host, nil)
	return cfg, nil
}

func dialOne(ctx context.Context, c Config, ip string) (net.Conn, *bufio.Reader, error) {
	var tcfg *tls.Config
	if !c.Plain {
		var err error
		if tcfg, err = tlsConfigFor(c); err != nil {
			return nil, nil, err
		}
	}
	addr, host := ip, c.Host
	if _, _, err := net.SplitHostPort(ip); err != nil {
		addr = net.JoinHostPort(strings.Trim(ip, "[]"), "443") // "[::1]" without a port
	}
	d := net.Dialer{Timeout: connectTTL}
	conn, err := d.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, nil, err
	}
	tcp := conn
	stop := context.AfterFunc(ctx, func() { tcp.Close() }) // lost the race: abort at once
	conn.SetDeadline(time.Now().Add(upgradeTTL))
	if !c.Plain {
		var raw net.Conn = conn
		if c.Fragment {
			fp := fragParamsFrom(c)
			raw = &fragConn{Conn: conn, p: &fp}
		}
		t := tls.Client(raw, tcfg)
		if err := t.Handshake(); err != nil {
			conn.Close()
			return nil, nil, err
		}
		if t.ConnectionState().NegotiatedProtocol == "h2" {
			conn.Close() // the WebSocket upgrade below is HTTP/1.1
			return nil, nil, errors.New("server chose h2; the WebSocket upgrade needs http/1.1 (check alpn)")
		}
		conn = t
	}
	key := make([]byte, 16)
	rand.Read(key)
	req := &http.Request{Method: "GET", Host: host, URL: &url.URL{Path: "/"}, Header: http.Header{
		"Upgrade": {"websocket"}, "Connection": {"Upgrade"}, "Sec-WebSocket-Version": {"13"},
		"Sec-WebSocket-Key": {base64.StdEncoding.EncodeToString(key)}, "User-Agent": {"Mozilla/5.0"},
	}}
	if p := c.Exits[c.Exit]; p != "" {
		req.URL.RawQuery = url.Values{"proxyip": {p}}.Encode()
	}
	br := bufio.NewReader(conn)
	err = req.Write(conn)
	var res *http.Response
	if err == nil {
		res, err = http.ReadResponse(br, req)
	}
	if err == nil && res.StatusCode != 101 {
		err = errors.New("worker answered " + res.Status)
	}
	if err != nil {
		conn.Close()
		return nil, nil, err
	}
	if !stop() {
		conn.Close()
		return nil, nil, ctx.Err()
	}
	conn.SetDeadline(time.Time{})
	return conn, br, nil
}

// writeFrame sends one masked binary frame in a single Write.
func writeFrame(w io.Writer, p []byte) error {
	h := []byte{0x82}
	if len(p) < 126 {
		h = append(h, 0x80|byte(len(p)))
	} else {
		h = binary.BigEndian.AppendUint16(append(h, 0x80|126), uint16(len(p)))
	}
	var m [4]byte
	rand.Read(m[:])
	h = append(h, m[:]...)
	for i, x := range p {
		h = append(h, x^m[i%4])
	}
	_, err := w.Write(h)
	return err
}

// readFrame returns the next data payload; pings are ignored.
func readFrame(r *bufio.Reader) ([]byte, error) {
	for {
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, err
		}
		n := uint64(h[1] & 0x7f)
		if n >= 126 {
			ext := make([]byte, 8)
			size := 2
			if n == 127 {
				size = 8
			}
			if _, err := io.ReadFull(r, ext[8-size:]); err != nil {
				return nil, err
			}
			n = binary.BigEndian.Uint64(ext)
		}
		if n > 4<<20 {
			return nil, errors.New("frame too large")
		}
		p := make([]byte, n)
		if _, err := io.ReadFull(r, p); err != nil {
			return nil, err
		}
		switch h[0] & 0x0f {
		case 8:
			return nil, io.EOF
		case 0, 2:
			return p, nil
		}
	}
}
