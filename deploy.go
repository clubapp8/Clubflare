package main

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

//go:embed worker.js
var workerJS []byte

const cfAPI = "https://api.cloudflare.com/client/v4"

var (
	tokenChars  = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	globalKeyRe = regexp.MustCompile(`^[0-9a-f]{37}$`)
	accountIDRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	// Only Workers this tool created (cf- + 8 hex) may be updated or deleted by name.
	scriptNameRe    = regexp.MustCompile(`^cf-[0-9a-f]{8}$`)
	uuidRe          = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	workerVersionRe = regexp.MustCompile(`WORKER_VERSION\s*=\s*(\d+)`)
	cfHTTPClient    = &http.Client{Timeout: 30 * time.Second}
)

// normalizeToken cleans a pasted API token. Cloudflare only accepts [A-Za-z0-9_-] in a Bearer
// token, so hidden characters, quotes, spaces and line breaks (a long token copied over two
// lines) are dropped. For a pasted `curl ... "Authorization: Bearer <token>"` command only the
// part after "Bearer" is used. A Global API Key cannot be used as a Bearer token.
func normalizeToken(in string) (string, error) {
	t := in
	if i := strings.LastIndex(strings.ToLower(t), "bearer"); i >= 0 {
		t = strings.TrimLeft(t[i+6:], " \t\r\n")
		if q := strings.IndexAny(t, `"'`); q > 0 {
			t = t[:q]
		}
	}
	t = tokenChars.ReplaceAllString(t, "")
	switch {
	case t == "":
		return "", errors.New("the API token is empty")
	case globalKeyRe.MatchString(t):
		return "", errors.New("this looks like the Global API Key; create an API token instead (permission: Workers Scripts: Edit)")
	case len(t) < 30:
		return "", errors.New("that does not look like a Cloudflare API token; copy the token itself")
	}
	return t, nil
}

// cfError carries Cloudflare's own status and error code so the person can see which step failed.
type cfError struct {
	Step   string
	Status int
	Code   int
	Msg    string
}

func (e *cfError) Error() string {
	s := fmt.Sprintf("%s: Cloudflare %d", e.Step, e.Status)
	if e.Code != 0 {
		s += fmt.Sprintf(" (code %d)", e.Code)
	}
	if e.Msg != "" {
		s += ": " + e.Msg
	}
	return s
}

func (e *cfError) isAuth() bool { return e.Status == 401 || e.Status == 403 }

// cfCall makes one Cloudflare API call and returns the "result" part of the answer.
func cfCall(step, token, method, path, ctype string, body []byte) (json.RawMessage, error) {
	req, err := http.NewRequest(method, cfAPI+path, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", step, err)
	}
	req.Header.Set("Authorization", "Bearer "+token)
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	res, err := cfHTTPClient.Do(req)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", step, err)
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	var r struct {
		Success bool
		Result  json.RawMessage
		Errors  []struct {
			Code    int
			Message string
		}
	}
	if json.Unmarshal(raw, &r) == nil && r.Success {
		return r.Result, nil
	}
	if json.Unmarshal(raw, &r) != nil && res.StatusCode >= 200 && res.StatusCode < 300 && len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil // some endpoints answer 2xx with an empty body
	}
	e := &cfError{Step: step, Status: res.StatusCode}
	if len(r.Errors) > 0 {
		e.Code, e.Msg = r.Errors[0].Code, r.Errors[0].Message
	}
	return nil, e
}

// explainAuth turns a bare 401/403 into something the person can act on. It asks Cloudflare
// whether the token itself is valid (user tokens and account-owned tokens use different endpoints).
func explainAuth(token, account string, e *cfError) error {
	status := func(path string) (string, bool) {
		res, err := cfCall("verify", token, "GET", path, "", nil)
		if err != nil {
			return "", false
		}
		var v struct{ Status string }
		json.Unmarshal(res, &v)
		return v.Status, true
	}
	st, ok := status("/user/tokens/verify")
	if !ok {
		st, ok = status("/accounts/" + url.PathEscape(account) + "/tokens/verify")
	}
	var hint string
	switch {
	case !ok:
		hint = "Cloudflare does not accept this token for this account. Check that the token is complete and not deleted, and that the Account ID is the one the token was created for."
	case st != "active":
		hint = "the token is " + st + "; create a new one."
	default:
		hint = "the token is valid but is not allowed to create Workers on this account. Edit it: Account > Workers Scripts > Edit, and Account Resources must include this exact account (the Account ID must be the 32-character ID of that account, not a Zone ID)."
	}
	return fmt.Errorf("%w. %s", e, hint)
}

// bundledWorkerVersion is the WORKER_VERSION constant inside the embedded worker.js (0 if absent).
// The app stores it per account after a deploy and compares it later to offer an update.
func bundledWorkerVersion() int {
	m := workerVersionRe.FindSubmatch(workerJS)
	if m == nil {
		return 0
	}
	n := 0
	for _, c := range m[1] {
		n = n*10 + int(c-'0')
	}
	return n
}

// checkCreds cleans the token and returns the account ID: the one given (checked), or, when it was
// left empty, the token's only account (GET /accounts, see onlyAccount).
func checkCreds(account, token string) (string, string, error) {
	account = strings.TrimSpace(account)
	if strings.TrimSpace(token) == "" {
		return "", "", errors.New("api_token is required")
	}
	token, err := normalizeToken(token)
	if err != nil {
		return "", "", err
	}
	if account == "" {
		account, err = onlyAccount(token)
		return account, token, err
	}
	if !accountIDRe.MatchString(account) {
		return "", "", errors.New("the Account ID must be 32 hex characters (Cloudflare dashboard > Workers & Pages > right side, Account ID)")
	}
	return account, token, nil
}

// cfAccountInfo is one Cloudflare account a token can use.
type cfAccountInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// listAccounts asks Cloudflare which accounts the token can use (GET /accounts), so the Account ID does not
// have to be copied by hand. Entries without a valid 32-hex ID are dropped; the result is never nil.
func listAccounts(token string) ([]cfAccountInfo, error) {
	token, err := normalizeToken(token)
	if err != nil {
		return nil, err
	}
	raw, e := cfCall("list accounts", token, "GET", "/accounts?per_page=50", "", nil)
	if e != nil {
		var ce *cfError
		if errors.As(e, &ce) && ce.isAuth() {
			return nil, fmt.Errorf("%w. This token may not be allowed to list accounts: add Account > Account Settings > Read to it, or paste the Account ID (Cloudflare dashboard > Workers & Pages > right side)", e)
		}
		return nil, e
	}
	var all []cfAccountInfo
	if err := json.Unmarshal(raw, &all); err != nil {
		return nil, fmt.Errorf("list accounts: %w", err)
	}
	out := make([]cfAccountInfo, 0, len(all))
	for _, a := range all {
		if accountIDRe.MatchString(a.ID) {
			out = append(out, a)
		}
	}
	return out, nil
}

// onlyAccount is the Account ID for a token given without one: its single account. No account, or several
// (the error names them), means the caller has to provide the ID.
func onlyAccount(token string) (string, error) {
	list, err := listAccounts(token)
	if err != nil {
		return "", err
	}
	switch len(list) {
	case 0:
		return "", errors.New("this token can see no Cloudflare account: check its Account Resources, or paste the Account ID")
	case 1:
		return list[0].ID, nil
	}
	parts := make([]string, len(list))
	for i, a := range list {
		parts[i] = fmt.Sprintf("%s (%s)", a.Name, a.ID)
	}
	return "", fmt.Errorf("this token can use several accounts, so the Account ID is required: %s", strings.Join(parts, "; "))
}

// authHint adds the "what to do" explanation to a bare 401/403.
func authHint(token, account string, e error) error {
	var ce *cfError
	if errors.As(e, &ce) && ce.isAuth() {
		return explainAuth(token, account, ce)
	}
	return e
}

// workerOptions are the optional settings written to the Worker's ENV text binding
// (read by settings() in worker.js, WORKER_VERSION >= 4). Both fields empty = no ENV binding at all,
// exactly like Workers deployed before ENV existed (they only have the UUID secret).
type workerOptions struct {
	PIPs []string `json:"pips"` // fallback exits (host or IP, no port); one is chosen at random per connection
	FB   string   `json:"fb"`   // cover site: non-WebSocket requests are proxied to this http(s) URL
}

const (
	maxPIPs = 16
	maxFB   = 512
)

var hostRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$`)

// clean validates and normalizes options (trims, drops blanks and duplicates). It rejects anything the
// Worker would silently ignore, so a typo is reported instead of leaving a half-working Worker.
func (o workerOptions) clean() (workerOptions, error) {
	out := workerOptions{PIPs: []string{}}
	seen := map[string]bool{}
	for _, p := range o.PIPs {
		p = strings.TrimSpace(p)
		if p == "" || seen[strings.ToLower(p)] {
			continue
		}
		if len(p) > 253 || (net.ParseIP(p) == nil && !hostRe.MatchString(p)) {
			return out, fmt.Errorf("invalid ProxyIP %q: use a host name or an IP address without port or scheme", p)
		}
		seen[strings.ToLower(p)] = true
		out.PIPs = append(out.PIPs, p)
	}
	if len(out.PIPs) > maxPIPs {
		return out, fmt.Errorf("at most %d ProxyIPs are allowed", maxPIPs)
	}
	if fb := strings.TrimSpace(o.FB); fb != "" {
		u, err := url.Parse(fb)
		switch {
		case len(fb) > maxFB:
			return out, errors.New("the cover site URL is too long")
		case err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "":
			return out, errors.New("the cover site must be a full http:// or https:// URL")
		case u.User != nil:
			return out, errors.New("the cover site URL must not contain a user name or password")
		}
		out.FB = fb
	}
	return out, nil
}

// envJSON is the value of the ENV binding, or "" when there is nothing to set. The UUID is not
// repeated here: it stays in its own secret binding, so ENV holds no secret and can be plain text.
func (o workerOptions) envJSON() string {
	if len(o.PIPs) == 0 && o.FB == "" {
		return ""
	}
	pips := o.PIPs
	if pips == nil {
		pips = []string{}
	}
	b, _ := json.Marshal(struct {
		V    int      `json:"v"`
		PIPs []string `json:"pips"`
		FB   string   `json:"fb,omitempty"`
	}{1, pips, o.FB})
	return string(b)
}

// deployResult describes one deployed Worker.
type deployResult struct {
	Host    string `json:"host"`
	UUID    string `json:"uuid"`
	Script  string `json:"script_name"`
	Version int    `json:"worker_version"`
	Updated bool   `json:"updated"` // true when an existing script was overwritten
}

// deploy creates a brand-new Worker. Kept for callers that only need host and uuid.
func deploy(account, token string) (host, uuid string, err error) {
	r, err := deployWorker(account, token, "", "")
	return r.Host, r.UUID, err
}

// deployWorker uploads worker.js. With name == "" it creates a new Worker with a fresh UUID.
// With a name (a cf-xxxxxxxx script made by this tool) it overwrites that same script and keeps
// the given UUID, so the saved host and UUID on the client stay valid and no orphan is left.
func deployWorker(account, token, name, uuid string) (deployResult, error) {
	return deployWorkerWith(account, token, name, uuid, workerOptions{})
}

// deployWorkerWith is deployWorker plus optional ENV settings. Uploading replaces ALL bindings of the
// script, so an update must pass the options again; with empty options the ENV binding is removed
// and the Worker behaves like one deployed before ENV existed.
func deployWorkerWith(account, token, name, uuid string, opts workerOptions) (res deployResult, err error) {
	if account, token, err = checkCreds(account, token); err != nil {
		return res, err
	}
	if opts, err = opts.clean(); err != nil {
		return res, err
	}
	res.Updated = name != ""
	if res.Updated {
		if !scriptNameRe.MatchString(name) {
			return res, errors.New("script name must look like cf-xxxxxxxx (a Worker made by this app)")
		}
		if !uuidRe.MatchString(uuid) {
			return res, errors.New("updating a Worker needs its existing UUID")
		}
	} else {
		u := make([]byte, 20)
		rand.Read(u)
		name = fmt.Sprintf("cf-%x", u[16:])
		u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
		uuid = fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
	}
	fail := func(e error) (deployResult, error) { return res, authHint(token, account, e) }
	base := "/accounts/" + url.PathEscape(account) + "/workers"

	// 1. The workers.dev subdomain. A new account has none (code 10007): register one like the dashboard does.
	var sub struct{ Subdomain string }
	raw, e := cfCall("workers.dev subdomain", token, "GET", base+"/subdomain", "", nil)
	if e != nil {
		var ce *cfError
		if !errors.As(e, &ce) || ce.Code != 10007 {
			return fail(e)
		}
	} else {
		json.Unmarshal(raw, &sub)
	}
	if sub.Subdomain == "" {
		b := make([]byte, 5)
		rand.Read(b)
		body, _ := json.Marshal(map[string]string{"subdomain": fmt.Sprintf("cf%x", b)})
		if raw, e = cfCall("register workers.dev subdomain", token, "PUT", base+"/subdomain", "application/json", body); e != nil {
			return fail(e)
		}
		json.Unmarshal(raw, &sub)
		if sub.Subdomain == "" {
			return res, errors.New("this account has no workers.dev subdomain yet; open Workers once in the Cloudflare dashboard")
		}
	}

	// 2. Upload the script (PUT is an upsert, so the same call updates). The metadata part is JSON.
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	bindings := []map[string]string{{"type": "secret_text", "name": "UUID", "text": uuid}}
	if env := opts.envJSON(); env != "" {
		bindings = append(bindings, map[string]string{"type": "plain_text", "name": "ENV", "text": env})
	}
	meta, _ := json.Marshal(map[string]any{
		"main_module": "worker.js", "compatibility_date": time.Now().UTC().Format("2006-01-02"),
		"bindings": bindings,
	})
	mp, _ := m.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="metadata"`},
		"Content-Type":        {"application/json"},
	})
	mp.Write(meta)
	p, _ := m.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="worker.js"; filename="worker.js"`},
		"Content-Type":        {"application/javascript+module"},
	})
	p.Write(workerJS)
	m.Close()
	if _, e = cfCall("upload Worker", token, "PUT", base+"/scripts/"+name, m.FormDataContentType(), b.Bytes()); e != nil {
		return fail(e)
	}

	// 3. Turn on the workers.dev address (idempotent).
	if _, e = cfCall("enable workers.dev", token, "POST", base+"/scripts/"+name+"/subdomain", "application/json", []byte(`{"enabled":true}`)); e != nil {
		return fail(e)
	}
	res.Host, res.UUID, res.Script, res.Version = name+"."+sub.Subdomain+".workers.dev", uuid, name, bundledWorkerVersion()
	return res, nil
}

// deleteWorker removes one Worker made by this tool. A script that is already gone counts as success.
func deleteWorker(account, token, name string) error {
	account, token, err := checkCreds(account, token)
	if err != nil {
		return err
	}
	if !scriptNameRe.MatchString(name) {
		return errors.New("only Workers named cf-xxxxxxxx (made by this app) can be deleted")
	}
	_, e := cfCall("delete Worker", token, "DELETE", "/accounts/"+url.PathEscape(account)+"/workers/scripts/"+name, "", nil)
	var ce *cfError
	if errors.As(e, &ce) && ce.Status == 404 {
		return nil
	}
	return authHint(token, account, e)
}

// listOrphans returns this tool's Workers (cf-xxxxxxxx) on the account, except the ones in keep.
// Nothing is deleted here; the app shows the list and deletes only what the person confirms.
func listOrphans(account, token string, keep []string) ([]string, error) {
	account, token, err := checkCreds(account, token)
	if err != nil {
		return nil, err
	}
	raw, e := cfCall("list Workers", token, "GET", "/accounts/"+url.PathEscape(account)+"/workers/scripts", "", nil)
	if e != nil {
		return nil, authHint(token, account, e)
	}
	var all []struct{ ID string }
	json.Unmarshal(raw, &all)
	skip := map[string]bool{}
	for _, k := range keep {
		skip[k] = true
	}
	out := []string{}
	for _, s := range all {
		if scriptNameRe.MatchString(s.ID) && !skip[s.ID] {
			out = append(out, s.ID)
		}
	}
	sort.Strings(out)
	return out, nil
}
