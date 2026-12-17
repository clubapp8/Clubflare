package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

type rt struct{ h http.Handler }

func (r rt) RoundTrip(q *http.Request) (*http.Response, error) {
	w := httptest.NewRecorder()
	r.h.ServeHTTP(w, q)
	return w.Result(), nil
}

func mock(t *testing.T, h http.HandlerFunc) {
	old := cfHTTPClient
	cfHTTPClient = &http.Client{Transport: rt{h}}
	t.Cleanup(func() { cfHTTPClient = old })
}

const acct = "0123456789abcdef0123456789abcdef"
const tok = "abcdefghijklmnopqrstuvwxyzABCDEF_0123456789-xyz"

func TestNormalizeToken(t *testing.T) {
	got, err := normalizeToken("  \"" + tok[:20] + "\n" + tok[20:] + "\" \u200b")
	if err != nil || got != tok {
		t.Fatalf("got %q %v", got, err)
	}
	got, _ = normalizeToken(`curl -H "Authorization: Bearer ` + tok + `" https://x`)
	if got != tok {
		t.Fatalf("bearer: %q", got)
	}
	if _, err := normalizeToken("0123456789abcdef0123456789abcdef01234"); err == nil {
		t.Fatal("global key accepted")
	}
	if _, err := normalizeToken("short"); err == nil {
		t.Fatal("short accepted")
	}
}

func TestDeployOK(t *testing.T) {
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+tok {
			t.Error("bad auth header")
		}
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/subdomain"):
			w.Write([]byte(`{"success":true,"result":{"subdomain":"me"}}`))
		case r.Method == "PUT":
			if !strings.Contains(r.Header.Get("Content-Type"), "multipart/form-data") {
				t.Error("not multipart")
			}
			w.Write([]byte(`{"success":true,"result":{}}`))
		default:
			w.Write([]byte(`{"success":true,"result":{}}`))
		}
	})
	host, uuid, err := deploy(acct, " "+tok+"\n")
	if err != nil || !strings.HasSuffix(host, ".me.workers.dev") || len(uuid) != 36 {
		t.Fatalf("%q %q %v", host, uuid, err)
	}
}

func TestDeployRegistersSubdomain(t *testing.T) {
	registered := false
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/subdomain"):
			w.WriteHeader(404)
			w.Write([]byte(`{"success":false,"errors":[{"code":10007,"message":"not found"}]}`))
		case r.Method == "PUT" && strings.HasSuffix(r.URL.Path, "/subdomain"):
			registered = true
			w.Write([]byte(`{"success":true,"result":{"subdomain":"fresh"}}`))
		default:
			w.Write([]byte(`{"success":true,"result":{}}`))
		}
	})
	host, _, err := deploy(acct, tok)
	if err != nil || !registered || !strings.HasSuffix(host, ".fresh.workers.dev") {
		t.Fatalf("%q %v %v", host, registered, err)
	}
}

func TestDeploy403Diagnosis(t *testing.T) {
	// Token is valid but lacks the permission.
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/user/tokens/verify") {
			w.Write([]byte(`{"success":true,"result":{"status":"active"}}`))
			return
		}
		w.WriteHeader(403)
		w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
	})
	_, _, err := deploy(acct, tok)
	if err == nil || !strings.Contains(err.Error(), "workers.dev subdomain: Cloudflare 403 (code 10000)") || !strings.Contains(err.Error(), "Workers Scripts") {
		t.Fatalf("%v", err)
	}
	// Token not accepted at all.
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"success":false,"errors":[{"code":10000,"message":"Authentication error"}]}`))
	})
	_, _, err = deploy(acct, tok)
	if err == nil || !strings.Contains(err.Error(), "does not accept this token") {
		t.Fatalf("%v", err)
	}
}

func TestBadAccountID(t *testing.T) {
	if _, _, err := deploy("not-an-id", tok); err == nil || !strings.Contains(err.Error(), "32 hex") {
		t.Fatalf("%v", err)
	}
}
