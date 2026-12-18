package main

// ECH gateway (P10): a tiny local HTTP proxy that forwards ONLY Cloudflare's API (https://api.cloudflare.com/client/v4/...)
// and hides the server name with Encrypted Client Hello. For networks where api.cloudflare.com is blocked by its name (SNI):
// the app talks plain HTTP to 127.0.0.1, this file does the TLS part with an encrypted inner name.
//
// Written from scratch for this project (the idea, not the code, comes from BPB-VPN's gateway; see NOTICE).
// It is deliberately not a general proxy: one fixed upstream host, a fixed path prefix, a few methods, loopback only.
// Needs Go 1.23+ (crypto/tls ECH support on the client side).

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"path"
	"strings"
	"sync"
	"time"
)

const (
	echHost       = "api.cloudflare.com"
	echPathPrefix = "/client/v4/"
	echCacheTTL   = 30 * time.Minute
	echMaxBody    = 2 << 20 // a Worker script is a few KB
	svcbKeyECH    = 5
	dnsTypeA      = 1
	dnsTypeHTTPS  = 65
)

// DNS-over-HTTPS JSON endpoints, tried in order. IP literals: no name lookup is needed to reach them.
var dohServers = []string{
	"https://1.1.1.1/dns-query", "https://1.0.0.1/dns-query", "https://8.8.8.8/resolve",
	"https://8.8.4.4/resolve", "https://9.9.9.9:5053/dns-query", // more ways out where the first ones are filtered
}

// echFallbackIPs are Cloudflare API edge addresses used only when no DoH server could answer the A query
// (the ECH config itself still has to come from DoH). The same addresses BPB-VPN dials for api.cloudflare.com.
var echFallbackIPs = []string{"188.114.97.0", "188.114.96.0"}

type dohAnswer struct {
	Type int    `json:"type"`
	Data string `json:"data"`
}

type dohReply struct {
	Status int         `json:"Status"`
	Answer []dohAnswer `json:"Answer"`
}

// dohQuery asks the servers one after the other and returns the first non-empty answer set of the wanted type.
func dohQuery(ctx context.Context, hc *http.Client, servers []string, name string, qtype int) ([]dohAnswer, error) {
	var last error = errors.New("no DoH server")
	for _, s := range servers {
		u := fmt.Sprintf("%s?name=%s&type=%d", s, url.QueryEscape(name), qtype)
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
		if err != nil {
			last = err
			continue
		}
		req.Header.Set("Accept", "application/dns-json")
		resp, err := hc.Do(req)
		if err != nil {
			last = err
			continue
		}
		var r dohReply
		err = json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&r)
		resp.Body.Close()
		if err != nil || resp.StatusCode != http.StatusOK {
			last = fmt.Errorf("DoH %s: status %d, %v", s, resp.StatusCode, err)
			continue
		}
		var out []dohAnswer
		for _, a := range r.Answer {
			if a.Type == qtype {
				out = append(out, a)
			}
		}
		if len(out) > 0 {
			return out, nil
		}
		last = fmt.Errorf("DoH %s: no type %d answer for %s", s, qtype, name)
	}
	return nil, last
}

// svcbECH returns the ech parameter (an ECHConfigList) from the wire form of an SVCB/HTTPS record.
func svcbECH(wire []byte) ([]byte, error) {
	i := 2 // priority
	for {  // target name: labels up to the zero byte
		if i >= len(wire) {
			return nil, errors.New("svcb: short record")
		}
		l := int(wire[i])
		i += 1 + l
		if l == 0 {
			break
		}
	}
	for i+4 <= len(wire) {
		key, l := binary.BigEndian.Uint16(wire[i:]), int(binary.BigEndian.Uint16(wire[i+2:]))
		i += 4
		if i+l > len(wire) {
			return nil, errors.New("svcb: bad parameter length")
		}
		if key == svcbKeyECH {
			return wire[i : i+l], nil
		}
		i += l
	}
	return nil, errors.New("svcb: no ech parameter")
}

// parseECH finds the ECHConfigList in HTTPS answers. Resolvers return either the presentation form
// ("1 . alpn=h2 ech=BASE64 ...") or the generic form ("\# 63 0001...").
func parseECH(ans []dohAnswer) ([]byte, error) {
	for _, a := range ans {
		if a.Type != dnsTypeHTTPS {
			continue
		}
		d := strings.TrimSpace(a.Data)
		if strings.HasPrefix(d, `\#`) {
			f := strings.Fields(d)
			if len(f) < 3 {
				continue
			}
			wire, err := hex.DecodeString(strings.Join(f[2:], ""))
			if err != nil {
				continue
			}
			if cfg, err := svcbECH(wire); err == nil && len(cfg) > 0 {
				return cfg, nil
			}
			continue
		}
		for _, tok := range strings.Fields(d) {
			if v, ok := strings.CutPrefix(tok, "ech="); ok {
				cfg, err := base64.StdEncoding.DecodeString(strings.Trim(v, `"`))
				if err == nil && len(cfg) > 0 {
					return cfg, nil
				}
			}
		}
	}
	return nil, errors.New("no ech parameter in the HTTPS record")
}

func parseA(ans []dohAnswer) []string {
	var ips []string
	for _, a := range ans {
		if ip := net.ParseIP(strings.TrimSpace(a.Data)); a.Type == dnsTypeA && ip != nil && ip.To4() != nil {
			ips = append(ips, ip.String())
		}
	}
	return ips
}

// echResolver caches the ECH config and the addresses of api.cloudflare.com.
type echResolver struct {
	hc      *http.Client
	servers []string
	mu      sync.Mutex
	cfg     []byte
	ips     []string
	exp     time.Time
	port    string         // "443"; tests use another port
	roots   *x509.CertPool // nil = system roots; tests use their own
}

func newEchResolver() *echResolver {
	return &echResolver{hc: &http.Client{Timeout: 8 * time.Second}, servers: dohServers, port: "443"}
}

func (r *echResolver) get(ctx context.Context) ([]byte, []string, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.cfg != nil && len(r.ips) > 0 && time.Now().Before(r.exp) {
		return r.cfg, append([]string(nil), r.ips...), nil
	}
	h, err := dohQuery(ctx, r.hc, r.servers, echHost, dnsTypeHTTPS)
	if err != nil {
		return nil, nil, err
	}
	cfg, err := parseECH(h)
	if err != nil {
		return nil, nil, err
	}
	var ips []string
	if a, aerr := dohQuery(ctx, r.hc, r.servers, echHost, dnsTypeA); aerr == nil {
		ips = parseA(a)
	}
	if len(ips) == 0 {
		// The HTTPS (ECH) answer came, so DoH works; the A answer did not: use the known edge addresses.
		ips = append([]string(nil), echFallbackIPs...)
	}
	r.cfg, r.ips, r.exp = cfg, ips, time.Now().Add(echCacheTTL)
	return r.cfg, append([]string(nil), r.ips...), nil
}

func (r *echResolver) set(cfg []byte) {
	r.mu.Lock()
	r.cfg, r.exp = cfg, time.Now().Add(echCacheTTL)
	r.mu.Unlock()
}

func (r *echResolver) invalidate() {
	r.mu.Lock()
	r.cfg, r.ips = nil, nil
	r.mu.Unlock()
}

// tryECH dials the addresses with the given ECH config. When the server rejects ECH but sends a newer config,
// it is returned in retry so the caller can try once more with it.
func tryECH(ctx context.Context, cfg []byte, ips []string, port string, roots *x509.CertPool) (conn net.Conn, retry []byte, err error) {
	rand.Shuffle(len(ips), func(i, j int) { ips[i], ips[j] = ips[j], ips[i] })
	if len(ips) > 3 {
		ips = ips[:3]
	}
	tc := &tls.Config{ServerName: echHost, MinVersion: tls.VersionTLS13, NextProtos: []string{"http/1.1"}, EncryptedClientHelloConfigList: cfg, RootCAs: roots}
	err = errors.New("no address")
	for _, ip := range ips {
		d := net.Dialer{Timeout: 5 * time.Second}
		c, e := d.DialContext(ctx, "tcp", net.JoinHostPort(ip, port))
		if e != nil {
			err = e
			continue
		}
		t := tls.Client(c, tc)
		hctx, cancel := context.WithTimeout(ctx, 8*time.Second)
		e = t.HandshakeContext(hctx)
		cancel()
		if e != nil {
			c.Close()
			var rej *tls.ECHRejectionError
			if errors.As(e, &rej) && len(rej.RetryConfigList) > 0 {
				return nil, rej.RetryConfigList, e
			}
			err = e
			continue
		}
		return t, nil, nil
	}
	return nil, nil, err
}

func (r *echResolver) dialTLS(ctx context.Context, _, _ string) (net.Conn, error) {
	var last error
	for attempt := 0; attempt < 2; attempt++ {
		cfg, ips, err := r.get(ctx)
		if err != nil {
			return nil, err
		}
		c, retry, err := tryECH(ctx, cfg, ips, r.port, r.roots)
		if err == nil {
			return c, nil
		}
		last = err
		if retry != nil {
			r.set(retry)
		} else {
			r.invalidate()
		}
	}
	return nil, last
}

func (r *echResolver) transport() *http.Transport {
	return &http.Transport{DialTLSContext: r.dialTLS, IdleConnTimeout: 30 * time.Second, MaxIdleConnsPerHost: 2, ForceAttemptHTTP2: false}
}

var hopHeaders = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate", "Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHop(h http.Header) {
	for _, k := range hopHeaders {
		h.Del(k)
	}
}

func loopbackHost(hostport string) bool {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		h = hostport
	}
	h = strings.Trim(h, "[]")
	if strings.EqualFold(h, "localhost") {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// echGateway forwards allowed requests to api.cloudflare.com through rt (the ECH transport; a fake one in tests).
type echGateway struct{ rt http.RoundTripper }

func (g echGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A web page in the phone's browser cannot reach this through a rebound DNS name: only loopback Host values are served.
	if !loopbackHost(r.Host) {
		http.Error(w, "bad host", http.StatusForbidden)
		return
	}
	switch r.Method {
	case http.MethodGet, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete:
	default:
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	if p := r.URL.Path; !strings.HasPrefix(p, echPathPrefix) || path.Clean(p) != strings.TrimSuffix(p, "/") {
		http.Error(w, "only "+echPathPrefix+"... of "+echHost+" is served", http.StatusForbidden)
		return
	}
	out := r.Clone(r.Context())
	out.URL = &url.URL{Scheme: "https", Host: echHost, Path: r.URL.Path, RawPath: r.URL.RawPath, RawQuery: r.URL.RawQuery}
	out.Host = echHost
	out.RequestURI = ""
	out.Body = http.MaxBytesReader(w, r.Body, echMaxBody)
	stripHop(out.Header)
	out.Header.Del("X-Forwarded-For")
	resp, err := g.rt.RoundTrip(out)
	if err != nil {
		// Cloudflare's error shape, so the app can show the reason instead of a bare "502".
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusBadGateway)
		b, _ := json.Marshal(map[string]any{"success": false, "errors": []map[string]any{{"code": 0, "message": "ECH gateway: " + err.Error()}}})
		w.Write(b)
		return
	}
	defer resp.Body.Close()
	stripHop(resp.Header)
	for k, v := range resp.Header {
		w.Header()[k] = v
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// serveECH listens on a loopback address only and serves the gateway until the listener fails.
func serveECH(addr string) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil || !loopbackHost(host) {
		return fmt.Errorf("ech-listen must be a loopback address such as 127.0.0.1:1825, got %q", addr)
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	log.Printf("ECH gateway http://%s -> https://%s%s (ECH over DoH-resolved config)", l.Addr(), echHost, echPathPrefix)
	srv := &http.Server{Handler: echGateway{rt: newEchResolver().transport()}, ReadHeaderTimeout: 10 * time.Second}
	return srv.Serve(l)
}
