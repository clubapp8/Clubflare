package main

import (
	"bufio"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

func serve(listen string, s *Store) error {
	l, err := net.Listen("tcp", listen)
	if err != nil {
		return err
	}
	log.Printf("READY socks5://%s", l.Addr()) // apps wait for this line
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
	remote, br, err := dial(c)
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
	go func() {
		buf := make([]byte, 16<<10)
		for {
			n, err := app.Read(buf)
			if n > 0 && writeFrame(remote, buf[:n]) != nil {
				break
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

// fragConn splits the first write (TLS ClientHello) to hide the SNI from simple DPI.
type fragConn struct {
	net.Conn
	done bool
}

func (f *fragConn) Write(p []byte) (int, error) {
	if f.done {
		return f.Conn.Write(p)
	}
	f.done = true
	total := 0
	for len(p) > 0 {
		n := min(len(p), 40)
		w, err := f.Conn.Write(p[:n])
		total += w
		if err != nil {
			return total, err
		}
		p = p[n:]
		time.Sleep(5 * time.Millisecond)
	}
	return total, nil
}

// dial tries every entry IP in order until one completes the WebSocket upgrade.
func dial(c Config) (net.Conn, *bufio.Reader, error) {
	ips := c.CleanIPs
	if len(ips) == 0 {
		ips = []string{c.Host}
	}
	var last error
	for _, ip := range ips {
		conn, br, err := dialOne(c, ip)
		if err == nil {
			return conn, br, nil
		}
		last = err
	}
	return nil, nil, last
}

func dialOne(c Config, ip string) (net.Conn, *bufio.Reader, error) {
	addr, host := ip, c.Host
	if _, _, err := net.SplitHostPort(ip); err != nil {
		addr = net.JoinHostPort(ip, "443")
	}
	conn, err := net.DialTimeout("tcp", addr, 6*time.Second)
	if err != nil {
		return nil, nil, err
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second))
	if !c.Plain {
		var raw net.Conn = conn
		if c.Fragment {
			raw = &fragConn{Conn: conn}
		}
		t := tls.Client(raw, &tls.Config{ServerName: host, NextProtos: []string{"http/1.1"}})
		if err := t.Handshake(); err != nil {
			conn.Close()
			return nil, nil, err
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
