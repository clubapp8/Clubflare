package main

// P16: two optional, default-off performance features.
//
//   - keepalive: while a tunnel is idle, send a WebSocket ping now and then so that NATs and middle
//     boxes do not drop it. Pings are control frames: they are not Worker requests.
//   - warm: keep 1-2 already-upgraded WebSocket connections ready, so a new SOCKS connection can skip
//     the TCP + TLS + upgrade round trips. Every warm connection costs one Worker request (the free
//     plan has 100k a day), so the pool only refills while the tunnel was used recently.
//
// With both fields absent nothing here runs and the tunnel behaves exactly as before.

import (
	"bufio"
	"crypto/rand"
	"fmt"
	"io"
	"net"
	"sync"
	"sync/atomic"
	"time"
)

const (
	warmMax      = 2                // most warm connections kept
	warmMaxAge   = 45 * time.Second // older ones are closed instead of used
	warmIdle     = 2 * time.Minute  // stop refilling this long after the last real connection
	warmTick     = 10 * time.Second // how often the pool is looked after
	keepaliveMin = 5                // seconds
	keepaliveMax = 120              // seconds
)

// keepaliveFrom returns the ping interval for a profile (0 = off). Values are clamped to 5..120 s.
func keepaliveFrom(c Config) time.Duration {
	if c.Keepalive <= 0 {
		return 0
	}
	return time.Duration(min(max(c.Keepalive, keepaliveMin), keepaliveMax)) * time.Second
}

// warmFrom returns how many warm connections a profile wants (0 = off, at most warmMax).
func warmFrom(c Config) int {
	return min(max(c.Warm, 0), warmMax)
}

// pingFrame is an empty, masked WebSocket ping (control frame, opcode 9).
func pingFrame() []byte {
	var m [4]byte
	rand.Read(m[:])
	return append([]byte{0x89, 0x80}, m[:]...)
}

// keepalive pings remote whenever the tunnel has been idle for at least every/2 (so never more often
// than every/2, and an idle tunnel is pinged at least every `every`). last holds the Unix-nano time of
// the latest real traffic. It returns when done is closed or a ping cannot be written. Concurrent
// writes are safe: net.Conn serialises whole Write calls and a ping is a single Write.
func keepalive(remote io.Writer, every time.Duration, last *atomic.Int64, done <-chan struct{}) {
	t := time.NewTicker(every / 2)
	defer t.Stop()
	for {
		select {
		case <-done:
			return
		case now := <-t.C:
			if now.UnixNano()-last.Load() < int64(every/2) {
				continue
			}
			if _, err := remote.Write(pingFrame()); err != nil {
				return
			}
			last.Store(now.UnixNano())
		}
	}
}

type warmConn struct {
	conn net.Conn
	br   *bufio.Reader
	at   time.Time
}

// warmPool holds ready connections for one dial signature (see warmKey). A different signature (the
// user switched profile, exit or fragment settings) drops everything.
type warmPool struct {
	mu      sync.Mutex
	key     string
	ready   []warmConn
	filling int
	used    time.Time // last real connection; gates refilling
	dialer  func(Config) (net.Conn, *bufio.Reader, error)
}

var warm = &warmPool{dialer: dial}

// warmKey lists everything that changes how a connection is made. The UUID is not part of it: the
// VLESS header is sent after the upgrade, so a warm connection works for any UUID.
func warmKey(c Config) string {
	return fmt.Sprintf("%q|%q|%q|%v|%v|%v|%q|%q|%q|%v", c.Host, c.CleanIPs, c.Exits[c.Exit], c.Fragment,
		c.FragLen, c.FragInterval, c.FragMode, c.SNI, c.ALPN, c.Plain)
}

// resetLocked closes every ready connection and starts a fresh pool for key.
func (p *warmPool) resetLocked(key string) {
	for _, w := range p.ready {
		w.conn.Close()
	}
	p.ready, p.key = nil, key
}

// alive reports whether a warm connection can still be used: nothing may have arrived on it (a server
// close or any stray data means it is no good) and the peer must not have hung up.
func alive(w warmConn) bool {
	w.conn.SetReadDeadline(time.Now().Add(time.Millisecond))
	_, err := w.br.Peek(1)
	w.conn.SetReadDeadline(time.Time{})
	ne, ok := err.(net.Error)
	return ok && ne.Timeout()
}

// take returns a warm connection for c, or ok=false (the caller then dials normally). It also marks
// the tunnel as in use and tops the pool up in the background.
func (p *warmPool) take(c Config) (net.Conn, *bufio.Reader, bool) {
	want := warmFrom(c)
	p.mu.Lock()
	if want == 0 {
		if len(p.ready) > 0 {
			p.resetLocked("")
		}
		p.mu.Unlock()
		return nil, nil, false
	}
	p.used = time.Now()
	if k := warmKey(c); k != p.key {
		p.resetLocked(k)
	}
	var got *warmConn
	for len(p.ready) > 0 { // newest first
		w := p.ready[len(p.ready)-1]
		p.ready = p.ready[:len(p.ready)-1]
		if time.Since(w.at) > warmMaxAge || !alive(w) {
			w.conn.Close()
			continue
		}
		got = &w
		break
	}
	p.mu.Unlock()
	p.fill(c)
	if got == nil {
		return nil, nil, false
	}
	return got.conn, got.br, true
}

// fill starts background dials until the pool (ready + in progress) reaches the wanted size.
func (p *warmPool) fill(c Config) {
	want := warmFrom(c)
	key := warmKey(c)
	p.mu.Lock()
	if want == 0 || key != p.key {
		p.mu.Unlock()
		return
	}
	n := want - len(p.ready) - p.filling
	p.filling += max(n, 0)
	p.mu.Unlock()
	for ; n > 0; n-- {
		go func() {
			conn, br, err := p.dialer(c)
			p.mu.Lock()
			defer p.mu.Unlock()
			p.filling--
			if err != nil {
				return
			}
			if p.key != key || len(p.ready) >= warmFrom(c) { // profile changed meanwhile, or no room
				conn.Close()
				return
			}
			p.ready = append(p.ready, warmConn{conn, br, time.Now()})
		}()
	}
}

// maintain runs on a timer: drop stale connections and, if the tunnel was used recently, refill.
// Idle tunnels end up with an empty pool and cost no Worker requests.
func (p *warmPool) maintain(c Config, ok bool) {
	p.mu.Lock()
	if !ok || warmFrom(c) == 0 {
		if len(p.ready) > 0 {
			p.resetLocked("")
		}
		p.mu.Unlock()
		return
	}
	if k := warmKey(c); k != p.key {
		p.resetLocked(k)
	}
	keep := p.ready[:0]
	for _, w := range p.ready {
		if time.Since(w.at) > warmMaxAge {
			w.conn.Close()
		} else {
			keep = append(keep, w)
		}
	}
	p.ready = keep
	recent := time.Since(p.used) < warmIdle
	p.mu.Unlock()
	if recent {
		p.fill(c)
	}
}

// run calls maintain until the process ends.
func (p *warmPool) run(s *Store) {
	for range time.Tick(warmTick) {
		c, ok := s.current()
		p.maintain(c, ok)
	}
}

// connect returns a ready WebSocket to the Worker: a warm one if the profile asks for them and one is
// good, otherwise a fresh dial.
func connect(c Config) (net.Conn, *bufio.Reader, error) {
	if conn, br, ok := warm.take(c); ok {
		return conn, br, nil
	}
	return dial(c)
}
