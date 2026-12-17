//go:build go1.24

package main

// A real ECH handshake against a local TLS server (Go 1.24 can act as an ECH server), so the client half of the
// gateway (config, retry on rejection) is exercised without the network.

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"math/big"
	"net"
	"testing"
	"time"
)

// echConfig builds one ECHConfig (version 0xfe0d) and the ECHConfigList that wraps it.
func echConfig(id byte, pub []byte, publicName string) (config, list []byte) {
	u16 := func(v int) []byte { b := make([]byte, 2); binary.BigEndian.PutUint16(b, uint16(v)); return b }
	c := []byte{id}
	c = append(c, u16(0x0020)...)                                  // KEM: DHKEM(X25519, HKDF-SHA256)
	c = append(c, append(u16(len(pub)), pub...)...)                // public key
	c = append(c, append(u16(4), append(u16(1), u16(1)...)...)...) // one suite: HKDF-SHA256 + AES-128-GCM
	c = append(c, 64)                                              // maximum name length
	c = append(c, byte(len(publicName)))
	c = append(c, publicName...)
	c = append(c, u16(0)...) // no extensions
	config = append(append(u16(0xfe0d), u16(len(c))...), c...)
	list = append(u16(len(config)), config...)
	return
}

type echFixture struct {
	addr      string
	port      string
	roots     *x509.CertPool
	goodList  []byte
	wrongList []byte
	accepted  chan bool
}

func newEchFixture(t *testing.T) *echFixture {
	t.Helper()
	curve := ecdh.X25519()
	good, _ := curve.GenerateKey(rand.Reader)
	other, _ := curve.GenerateKey(rand.Reader)
	goodCfg, goodList := echConfig(7, good.PublicKey().Bytes(), "public.example.com")
	_, wrongList := echConfig(9, other.PublicKey().Bytes(), "public.example.com")

	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "test"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{echHost, "public.example.com"},
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA: true, BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	roots := x509.NewCertPool()
	roots.AddCert(leaf)

	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS13,
		EncryptedClientHelloKeys: []tls.EncryptedClientHelloKey{{
			Config: goodCfg, PrivateKey: good.Bytes(), SendAsRetry: true,
		}},
	}
	l, err := tls.Listen("tcp", "127.0.0.1:0", cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	f := &echFixture{roots: roots, goodList: goodList, wrongList: wrongList, accepted: make(chan bool, 8)}
	f.addr, f.port, _ = splitHP(l.Addr().String())
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				tc := c.(*tls.Conn)
				if tc.Handshake() == nil {
					f.accepted <- tc.ConnectionState().ECHAccepted
				}
			}()
		}
	}()
	return f
}

func splitHP(s string) (string, string, error) { return net.SplitHostPort(s) }

func TestECHHandshakeAccepted(t *testing.T) {
	f := newEchFixture(t)
	c, retry, err := tryECH(context.Background(), f.goodList, []string{f.addr}, f.port, f.roots)
	if err != nil || retry != nil {
		t.Fatalf("err %v retry %x", err, retry)
	}
	defer c.Close()
	if !c.(*tls.Conn).ConnectionState().ECHAccepted {
		t.Fatal("client says ECH not accepted")
	}
	if !<-f.accepted {
		t.Fatal("server says ECH not accepted")
	}
}

func TestECHRejectionReturnsRetryConfig(t *testing.T) {
	f := newEchFixture(t)
	c, retry, err := tryECH(context.Background(), f.wrongList, []string{f.addr}, f.port, f.roots)
	if c != nil || err == nil || len(retry) == 0 {
		t.Fatalf("conn %v err %v retry %x: want a rejection with a retry config", c, err, retry)
	}
	if string(retry) != string(f.goodList) {
		t.Fatalf("retry config %x differs from the server's %x", retry, f.goodList)
	}
}

func TestDialTLSRetriesWithTheServersConfig(t *testing.T) {
	f := newEchFixture(t)
	r := newEchResolver()
	r.port, r.roots = f.port, f.roots
	r.cfg, r.ips, r.exp = f.wrongList, []string{f.addr}, time.Now().Add(time.Hour) // stale config cached
	c, err := r.dialTLS(context.Background(), "tcp", "api.cloudflare.com:443")
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !c.(*tls.Conn).ConnectionState().ECHAccepted {
		t.Fatal("second attempt did not use ECH")
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if string(r.cfg) != string(f.goodList) {
		t.Fatal("the resolver did not keep the server's new config")
	}
}
