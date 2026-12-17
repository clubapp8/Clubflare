package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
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

func TestDeployReturnsNameAndVersion(t *testing.T) {
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/subdomain") {
			w.Write([]byte(`{"success":true,"result":{"subdomain":"me"}}`))
			return
		}
		w.Write([]byte(`{"success":true,"result":{}}`))
	})
	r, err := deployWorker(acct, tok, "", "")
	if err != nil || r.Updated || !scriptNameRe.MatchString(r.Script) || !strings.HasPrefix(r.Host, r.Script+".me.") {
		t.Fatalf("%+v %v", r, err)
	}
	if r.Version < 2 || r.Version != bundledWorkerVersion() {
		t.Fatalf("version %d", r.Version)
	}
}

func TestDeployUpdatesSameScriptKeepsUUID(t *testing.T) {
	const name, id = "cf-0a1b2c3d", "11111111-2222-4333-8444-555555555555"
	var puts []string
	var meta string
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/subdomain"):
			w.Write([]byte(`{"success":true,"result":{"subdomain":"me"}}`))
		case r.Method == "PUT":
			puts = append(puts, r.URL.Path)
			r.ParseMultipartForm(1 << 20)
			meta = r.FormValue("metadata")
			w.Write([]byte(`{"success":true,"result":{}}`))
		default:
			w.Write([]byte(`{"success":true,"result":{}}`))
		}
	})
	r, err := deployWorker(acct, tok, name, id)
	if err != nil || !r.Updated || r.UUID != id || r.Host != name+".me.workers.dev" {
		t.Fatalf("%+v %v", r, err)
	}
	if len(puts) != 1 || !strings.HasSuffix(puts[0], "/scripts/"+name) || !strings.Contains(meta, id) {
		t.Fatalf("puts=%v meta=%s", puts, meta)
	}
}

func TestDeployUpdateValidation(t *testing.T) {
	for _, c := range [][2]string{
		{"../evil", "11111111-2222-4333-8444-555555555555"},
		{"cf-0a1b2c3d/x", "11111111-2222-4333-8444-555555555555"},
		{"my-own-worker", "11111111-2222-4333-8444-555555555555"},
		{"cf-0a1b2c3d", ""},
		{"cf-0a1b2c3d", "not-a-uuid"},
	} {
		if _, err := deployWorker(acct, tok, c[0], c[1]); err == nil {
			t.Errorf("accepted %q %q", c[0], c[1])
		}
	}
}

func TestDeleteWorker(t *testing.T) {
	var got string
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		got = r.Method + " " + r.URL.Path
		w.Write([]byte(`{"success":true,"result":null}`))
	})
	if err := deleteWorker(acct, tok, "cf-0a1b2c3d"); err != nil || got != "DELETE /client/v4/accounts/"+acct+"/workers/scripts/cf-0a1b2c3d" {
		t.Fatalf("%q %v", got, err)
	}
	got = ""
	if err := deleteWorker(acct, tok, "production-api"); err == nil || got != "" {
		t.Fatalf("deleted a foreign worker: %q %v", got, err)
	}
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(404)
		w.Write([]byte(`{"success":false,"errors":[{"code":10007,"message":"workers.api.error.script_not_found"}]}`))
	})
	if err := deleteWorker(acct, tok, "cf-0a1b2c3d"); err != nil {
		t.Fatalf("404 should be success: %v", err)
	}
}

func TestListOrphans(t *testing.T) {
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte(`{"success":true,"result":[{"id":"cf-bbbbbbbb"},{"id":"my-site"},{"id":"cf-aaaaaaaa"},{"id":"cf-proxy"},{"id":"cf-cccccccc"}]}`))
	})
	got, err := listOrphans(acct, tok, []string{"cf-cccccccc"})
	if err != nil || !reflect.DeepEqual(got, []string{"cf-aaaaaaaa", "cf-bbbbbbbb"}) {
		t.Fatalf("%v %v", got, err)
	}
}

// bindingsOf deploys with opts against a mock and returns the "bindings" array of the upload metadata.
func bindingsOf(t *testing.T, opts workerOptions) []map[string]string {
	t.Helper()
	var meta string
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/subdomain"):
			w.Write([]byte(`{"success":true,"result":{"subdomain":"me"}}`))
		case r.Method == "PUT":
			r.ParseMultipartForm(1 << 20)
			meta = r.FormValue("metadata")
			w.Write([]byte(`{"success":true,"result":{}}`))
		default:
			w.Write([]byte(`{"success":true,"result":{}}`))
		}
	})
	if _, err := deployWorkerWith(acct, tok, "", "", opts); err != nil {
		t.Fatal(err)
	}
	var m struct{ Bindings []map[string]string }
	if err := json.Unmarshal([]byte(meta), &m); err != nil {
		t.Fatal(err)
	}
	return m.Bindings
}

func TestNoOptionsKeepsOnlyUUIDBinding(t *testing.T) {
	b := bindingsOf(t, workerOptions{})
	if len(b) != 1 || b[0]["name"] != "UUID" || b[0]["type"] != "secret_text" {
		t.Fatalf("%v", b)
	}
}

func TestOptionsWriteEnvBinding(t *testing.T) {
	b := bindingsOf(t, workerOptions{PIPs: []string{" a.example.com ", "A.example.com", "1.2.3.4", ""}, FB: "https://site.example/"})
	if len(b) != 2 || b[0]["name"] != "UUID" || b[1]["name"] != "ENV" || b[1]["type"] != "plain_text" {
		t.Fatalf("%v", b)
	}
	var env struct {
		V    int
		PIPs []string
		FB   string
	}
	if err := json.Unmarshal([]byte(b[1]["text"]), &env); err != nil {
		t.Fatal(err)
	}
	if env.V != 1 || !reflect.DeepEqual(env.PIPs, []string{"a.example.com", "1.2.3.4"}) || env.FB != "https://site.example/" {
		t.Fatalf("%+v", env)
	}
	if strings.Contains(b[1]["text"], b[0]["text"]) {
		t.Fatal("ENV must not repeat the UUID")
	}
}

func TestOptionsOnlyPIPsOmitsFB(t *testing.T) {
	b := bindingsOf(t, workerOptions{PIPs: []string{"x.example.com"}})
	if len(b) != 2 || strings.Contains(b[1]["text"], `"fb"`) {
		t.Fatalf("%v", b)
	}
}

func TestOptionsValidation(t *testing.T) {
	mock(t, func(w http.ResponseWriter, r *http.Request) { t.Errorf("unexpected Cloudflare call %s %s", r.Method, r.URL.Path) })
	bad := []workerOptions{
		{PIPs: []string{"https://x.example.com"}},
		{PIPs: []string{"x.example.com:443"}},
		{PIPs: []string{"bad host"}},
		{PIPs: []string{"-x.example.com"}},
		{FB: "ftp://x.example.com"},
		{FB: "example.com"},
		{FB: "https://user:pw@x.example.com"},
		{FB: "https://" + strings.Repeat("a", 600) + ".com"},
		{PIPs: strings.Split("1.1.1.1,1.1.1.2,1.1.1.3,1.1.1.4,1.1.1.5,1.1.1.6,1.1.1.7,1.1.1.8,1.1.1.9,1.1.1.10,1.1.1.11,1.1.1.12,1.1.1.13,1.1.1.14,1.1.1.15,1.1.1.16,1.1.1.17", ",")},
	}
	for i, o := range bad {
		if _, err := o.clean(); err == nil {
			t.Errorf("case %d accepted: %+v", i, o)
		}
		// a rejected option must stop the deploy before any Cloudflare call
		if _, err := deployWorkerWith(acct, tok, "", "", o); err == nil {
			t.Errorf("case %d: deploy accepted", i)
		}
	}
	if _, err := (workerOptions{PIPs: []string{"2606:4700::1"}, FB: "http://x.example/a"}).clean(); err != nil {
		t.Fatal(err)
	}
}

// accountsHandler answers GET /accounts with the given JSON result and counts how often it was asked.
func accountsHandler(result string, asked *int) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/accounts"):
			*asked++
			w.Write([]byte(`{"success":true,"result":` + result + `}`))
		case r.Method == "GET" && strings.HasSuffix(r.URL.Path, "/subdomain"):
			w.Write([]byte(`{"success":true,"result":{"subdomain":"me"}}`))
		default:
			w.Write([]byte(`{"success":true,"result":{}}`))
		}
	}
}

func TestListAccountsKeepsOnlyValidIDs(t *testing.T) {
	asked := 0
	mock(t, accountsHandler(`[{"id":"`+acct+`","name":"Me"},{"id":"not-an-id","name":"Junk"}]`, &asked))
	got, err := listAccounts(" " + tok + "\n")
	want := []cfAccountInfo{{ID: acct, Name: "Me"}}
	if err != nil || !reflect.DeepEqual(got, want) || asked != 1 {
		t.Fatalf("%+v %v asked=%d", got, err, asked)
	}
}

func TestListAccountsEmptyIsNotNil(t *testing.T) {
	asked := 0
	mock(t, accountsHandler(`[]`, &asked))
	got, err := listAccounts(tok)
	if err != nil || got == nil || len(got) != 0 {
		t.Fatalf("%#v %v", got, err)
	}
}

func TestListAccountsAuthHint(t *testing.T) {
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(403)
		w.Write([]byte(`{"success":false,"errors":[{"code":9109,"message":"Unauthorized"}]}`))
	})
	_, err := listAccounts(tok)
	if err == nil || !strings.Contains(err.Error(), "list accounts: Cloudflare 403") || !strings.Contains(err.Error(), "Account Settings") {
		t.Fatalf("%v", err)
	}
}

func TestDeployFindsTheOnlyAccount(t *testing.T) {
	asked := 0
	var putPath string
	h := accountsHandler(`[{"id":"`+acct+`","name":"Me"}]`, &asked)
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" && strings.Contains(r.URL.Path, "/scripts/") {
			putPath = r.URL.Path
		}
		h(w, r)
	})
	// Account ID left empty: the token's only account is used.
	res, err := deployWorker("", tok, "", "")
	if err != nil || asked != 1 || !strings.Contains(putPath, "/accounts/"+acct+"/workers/scripts/") || !strings.HasSuffix(res.Host, ".me.workers.dev") {
		t.Fatalf("%+v %v asked=%d put=%q", res, err, asked, putPath)
	}
}

func TestDeployWithAccountIDDoesNotListAccounts(t *testing.T) {
	asked := 0
	mock(t, accountsHandler(`[]`, &asked))
	if _, err := deployWorker(acct, tok, "", ""); err != nil || asked != 0 {
		t.Fatalf("%v asked=%d", err, asked)
	}
}

func TestDeployAsksWhichAccount(t *testing.T) {
	other := "fedcba9876543210fedcba9876543210"
	asked, puts := 0, 0
	h := accountsHandler(`[{"id":"`+acct+`","name":"Work"},{"id":"`+other+`","name":"Home"}]`, &asked)
	mock(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == "PUT" {
			puts++
		}
		h(w, r)
	})
	_, err := deployWorker("", tok, "", "")
	if err == nil || puts != 0 || !strings.Contains(err.Error(), "several accounts") ||
		!strings.Contains(err.Error(), "Work ("+acct+")") || !strings.Contains(err.Error(), "Home ("+other+")") {
		t.Fatalf("%v puts=%d", err, puts)
	}
}

func TestDeployWithNoVisibleAccount(t *testing.T) {
	asked := 0
	mock(t, accountsHandler(`[]`, &asked))
	if _, err := deployWorker("", tok, "", ""); err == nil || !strings.Contains(err.Error(), "no Cloudflare account") {
		t.Fatalf("%v", err)
	}
}

func TestDeleteFindsTheAccount(t *testing.T) {
	asked := 0
	mock(t, accountsHandler(`[{"id":"`+acct+`","name":"Me"}]`, &asked))
	if err := deleteWorker("", tok, "cf-0123abcd"); err != nil || asked != 1 {
		t.Fatalf("delete: %v asked=%d", err, asked)
	}
}
