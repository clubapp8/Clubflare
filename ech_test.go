package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
)

// svcb builds the wire form of an HTTPS record: priority, target ".", then key/value parameters.
func svcb(params ...[]byte) []byte {
	w := []byte{0, 1, 0}
	for _, p := range params {
		w = append(w, p...)
	}
	return w
}

func param(key uint16, val []byte) []byte {
	b := make([]byte, 4, 4+len(val))
	binary.BigEndian.PutUint16(b, key)
	binary.BigEndian.PutUint16(b[2:], uint16(len(val)))
	return append(b, val...)
}

func TestSvcbECH(t *testing.T) {
	cfg := []byte{0xfe, 0x0d, 0x00, 0x03, 1, 2, 3}
	got, err := svcbECH(svcb(param(1, []byte{2, 'h', '2'}), param(5, cfg), param(4, []byte{1, 1, 1, 1})))
	if err != nil || string(got) != string(cfg) {
		t.Fatalf("got %x, %v", got, err)
	}
	for name, w := range map[string][]byte{
		"no ech":       svcb(param(1, []byte{2, 'h', '2'})),
		"short":        {0, 1},
		"bad length":   append(svcb(), 0, 5, 0, 9, 1),
		"target label": {0, 1, 5, 'a'},
	} {
		if _, err := svcbECH(w); err == nil {
			t.Errorf("%s: want error", name)
		}
	}
}

func TestParseECHForms(t *testing.T) {
	cfg := []byte{0xfe, 0x0d, 0, 2, 9, 9}
	pres := dohAnswer{Type: 65, Data: `1 . alpn="h2,h3" ipv4hint=1.1.1.1 ech="` + base64.StdEncoding.EncodeToString(cfg) + `"`}
	wire := svcb(param(5, cfg))
	gen := dohAnswer{Type: 65, Data: `\# ` + strconv.Itoa(len(wire)) + " " + hex.EncodeToString(wire)}
	for name, a := range map[string]dohAnswer{"presentation": pres, "generic": gen} {
		got, err := parseECH([]dohAnswer{{Type: 1, Data: "1.2.3.4"}, a})
		if err != nil || string(got) != string(cfg) {
			t.Errorf("%s: got %x, %v", name, got, err)
		}
	}
	if _, err := parseECH([]dohAnswer{{Type: 65, Data: "1 . alpn=h2"}}); err == nil {
		t.Error("record without ech must fail")
	}
	if _, err := parseECH([]dohAnswer{{Type: 65, Data: "1 . ech=!!!notbase64"}}); err == nil {
		t.Error("bad base64 must fail")
	}
}

func TestParseA(t *testing.T) {
	got := parseA([]dohAnswer{{Type: 1, Data: "104.19.192.29"}, {Type: 1, Data: "not-an-ip"}, {Type: 28, Data: "2606:4700::1"}, {Type: 1, Data: " 1.2.3.4 "}})
	if strings.Join(got, ",") != "104.19.192.29,1.2.3.4" {
		t.Fatalf("got %v", got)
	}
}

func TestDohQueryFallsThroughServers(t *testing.T) {
	bad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { http.Error(w, "no", 500) }))
	empty := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { io.WriteString(w, `{"Status":0,"Answer":[]}`) }))
	var gotQuery, gotAccept string
	good := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotQuery, gotAccept = r.URL.RawQuery, r.Header.Get("Accept")
		io.WriteString(w, `{"Status":0,"Answer":[{"type":5,"data":"x."},{"type":1,"data":"1.2.3.4"}]}`)
	}))
	defer bad.Close()
	defer empty.Close()
	defer good.Close()
	ans, err := dohQuery(context.Background(), http.DefaultClient, []string{bad.URL, empty.URL, good.URL}, "api.cloudflare.com", 1)
	if err != nil || len(ans) != 1 || ans[0].Data != "1.2.3.4" {
		t.Fatalf("got %v, %v", ans, err)
	}
	if gotQuery != "name=api.cloudflare.com&type=1" || gotAccept != "application/dns-json" {
		t.Fatalf("query %q accept %q", gotQuery, gotAccept)
	}
	if _, err := dohQuery(context.Background(), http.DefaultClient, []string{bad.URL}, "x", 1); err == nil {
		t.Fatal("all servers failing must be an error")
	}
}

// fakeRT records the request the gateway would send upstream.
type fakeRT struct {
	req  *http.Request
	body string
	err  error
}

func (f *fakeRT) RoundTrip(r *http.Request) (*http.Response, error) {
	f.req = r
	if r.Body != nil {
		b, _ := io.ReadAll(r.Body)
		f.body = string(b)
	}
	if f.err != nil {
		return nil, f.err
	}
	h := http.Header{"Content-Type": {"application/json"}, "Connection": {"close"}, "X-Test": {"1"}}
	return &http.Response{StatusCode: 201, Header: h, Body: io.NopCloser(strings.NewReader(`{"success":true}`))}, nil
}

func gw(t *testing.T, rt *fakeRT, method, target, host, body string) *httptest.ResponseRecorder {
	t.Helper()
	r := httptest.NewRequest(method, target, strings.NewReader(body))
	r.Host = host
	r.Header.Set("Authorization", "Bearer secret")
	r.Header.Set("X-Forwarded-For", "9.9.9.9")
	r.Header.Set("Connection", "keep-alive")
	w := httptest.NewRecorder()
	echGateway{rt: rt}.ServeHTTP(w, r)
	return w
}

func TestGatewayForwardsAllowedRequests(t *testing.T) {
	rt := &fakeRT{}
	w := gw(t, rt, "PUT", "/client/v4/accounts/abc/workers/scripts/cf-1?x=1", "127.0.0.1:1825", "payload")
	if w.Code != 201 || w.Body.String() != `{"success":true}` || w.Header().Get("X-Test") != "1" || w.Header().Get("Connection") != "" {
		t.Fatalf("response %d %q %v", w.Code, w.Body.String(), w.Header())
	}
	r := rt.req
	if r.URL.String() != "https://api.cloudflare.com/client/v4/accounts/abc/workers/scripts/cf-1?x=1" || r.Host != "api.cloudflare.com" || r.Method != "PUT" {
		t.Fatalf("upstream request %v host %q", r.URL, r.Host)
	}
	if r.Header.Get("Authorization") != "Bearer secret" || r.Header.Get("X-Forwarded-For") != "" || r.Header.Get("Connection") != "" || rt.body != "payload" {
		t.Fatalf("headers %v body %q", r.Header, rt.body)
	}
	if w := gw(t, &fakeRT{}, "GET", "/client/v4/user/tokens/verify", "localhost:1825", ""); w.Code != 201 {
		t.Fatalf("localhost host refused: %d", w.Code)
	}
}

func TestGatewayRefusesEverythingElse(t *testing.T) {
	cases := []struct {
		name, method, target, host string
		code                       int
	}{
		{"other path", "GET", "/graphql", "127.0.0.1:1", 403},
		{"prefix only", "GET", "/client/v4", "127.0.0.1:1", 403},
		{"dot dot", "GET", "/client/v4/../../etc", "127.0.0.1:1", 403},
		{"double slash", "GET", "/client/v4//x", "127.0.0.1:1", 403},
		{"absolute url", "GET", "http://evil.example/client/v4/x", "evil.example", 403},
		{"rebound host", "GET", "/client/v4/user", "evil.example:80", 403},
		{"connect", "CONNECT", "/client/v4/x", "127.0.0.1:1", 405},
		{"trace", "TRACE", "/client/v4/x", "127.0.0.1:1", 405},
	}
	for _, c := range cases {
		rt := &fakeRT{}
		w := gw(t, rt, c.method, c.target, c.host, "")
		if w.Code != c.code || rt.req != nil {
			t.Errorf("%s: code %d (want %d), forwarded %v", c.name, w.Code, c.code, rt.req != nil)
		}
	}
}

func TestGatewayUpstreamError(t *testing.T) {
	w := gw(t, &fakeRT{err: errors.New("boom")}, "GET", "/client/v4/user", "127.0.0.1:1", "")
	if w.Code != 502 || !strings.Contains(w.Body.String(), "boom") {
		t.Fatalf("got %d %q", w.Code, w.Body.String())
	}
}

func TestServeECHLoopbackOnly(t *testing.T) {
	for _, a := range []string{"0.0.0.0:1825", "192.168.1.5:1825", "example.com:1825", ":1825", "nonsense"} {
		if err := serveECH(a); err == nil || !strings.Contains(err.Error(), "loopback") {
			t.Errorf("%q: want loopback error, got %v", a, err)
		}
	}
}

func TestFakeECHShape(t *testing.T) {
	l, err := fakeECH(echOuter)
	if err != nil {
		t.Fatal(err)
	}
	if int(binary.BigEndian.Uint16(l)) != len(l)-2 {
		t.Fatalf("list length %d does not match the %d bytes after it", binary.BigEndian.Uint16(l), len(l)-2)
	}
	cfg := l[2:]
	if cfg[0] != 0xfe || cfg[1] != 0x0d || int(binary.BigEndian.Uint16(cfg[2:])) != len(cfg)-4 {
		t.Fatalf("bad ECHConfig header % x", cfg[:4])
	}
	if !strings.Contains(string(cfg), echOuter) {
		t.Fatal("public name missing")
	}
}

func TestResolverStartsWithoutDoH(t *testing.T) {
	r := newEchResolver()
	r.servers = nil // no DoH at all: the first config must still come out
	cfg, ips, err := r.get(context.Background())
	if err != nil || len(cfg) == 0 || len(ips) == 0 {
		t.Fatalf("cfg %d ips %v err %v", len(cfg), ips, err)
	}
	r.invalidate() // the made-up config failed with no retry config: the next lookup is DoH, which has no server here
	if _, _, err := r.get(context.Background()); err == nil {
		t.Fatal("want the DoH fallback to run (and fail with no servers)")
	}
	if _, _, err := r.get(context.Background()); err != nil {
		t.Fatalf("after a failed DoH lookup the no-lookup route must be tried again: %v", err)
	}
}
