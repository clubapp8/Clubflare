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
	"net/http"
	"net/textproto"
	"net/url"
	"regexp"
	"strings"
	"time"
)

//go:embed worker.js
var workerJS []byte

const cfAPI = "https://api.cloudflare.com/client/v4"

var (
	tokenChars   = regexp.MustCompile(`[^A-Za-z0-9_-]`)
	globalKeyRe  = regexp.MustCompile(`^[0-9a-f]{37}$`)
	accountIDRe  = regexp.MustCompile(`^[0-9a-f]{32}$`)
	cfHTTPClient = &http.Client{Timeout: 30 * time.Second}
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
		return "", errors.New("this looks like the Global API Key; create an API token instead (template: Edit Cloudflare Workers)")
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

// deploy uploads the worker to the user's own account.
func deploy(account, token string) (host, uuid string, err error) {
	account = strings.TrimSpace(account)
	if account == "" || token == "" {
		return "", "", errors.New("account_id and api_token are required")
	}
	if !accountIDRe.MatchString(account) {
		return "", "", errors.New("the Account ID must be 32 hex characters (Cloudflare dashboard > Workers & Pages > right side, Account ID)")
	}
	if token, err = normalizeToken(token); err != nil {
		return "", "", err
	}

	u := make([]byte, 20)
	rand.Read(u)
	name := fmt.Sprintf("cf-%x", u[16:])
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	uuid = fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])

	base := "/accounts/" + url.PathEscape(account) + "/workers"
	fail := func(e error) (string, string, error) {
		var ce *cfError
		if errors.As(e, &ce) && ce.isAuth() {
			e = explainAuth(token, account, ce)
		}
		return "", "", e
	}

	// 1. The workers.dev subdomain. A new account has none (code 10007): register one like the dashboard does.
	var sub struct{ Subdomain string }
	res, e := cfCall("workers.dev subdomain", token, "GET", base+"/subdomain", "", nil)
	if e != nil {
		var ce *cfError
		if !errors.As(e, &ce) || ce.Code != 10007 {
			return fail(e)
		}
	} else {
		json.Unmarshal(res, &sub)
	}
	if sub.Subdomain == "" {
		b := make([]byte, 5)
		rand.Read(b)
		body, _ := json.Marshal(map[string]string{"subdomain": fmt.Sprintf("cf%x", b)})
		if res, e = cfCall("register workers.dev subdomain", token, "PUT", base+"/subdomain", "application/json", body); e != nil {
			return fail(e)
		}
		json.Unmarshal(res, &sub)
		if sub.Subdomain == "" {
			return "", "", errors.New("this account has no workers.dev subdomain yet; open Workers once in the Cloudflare dashboard")
		}
	}

	// 2. Upload the script. The metadata part is JSON, with its own content type.
	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	meta, _ := json.Marshal(map[string]any{
		"main_module": "worker.js", "compatibility_date": time.Now().UTC().Format("2006-01-02"),
		"bindings": []map[string]string{{"type": "secret_text", "name": "UUID", "text": uuid}},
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

	// 3. Turn on the workers.dev address.
	if _, e = cfCall("enable workers.dev", token, "POST", base+"/scripts/"+name+"/subdomain", "application/json", []byte(`{"enabled":true}`)); e != nil {
		return fail(e)
	}
	return name + "." + sub.Subdomain + ".workers.dev", uuid, nil
}
