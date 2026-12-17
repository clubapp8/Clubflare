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
	"time"
)

//go:embed worker.js
var workerJS []byte

// deploy uploads the worker to the user's own account.
func deploy(account, token string) (host, uuid string, err error) {
	if account == "" || token == "" {
		return "", "", errors.New("account_id and api_token are required")
	}
	u := make([]byte, 20)
	rand.Read(u)
	name := fmt.Sprintf("cf-%x", u[16:])
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	uuid = fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])

	api := "https://api.cloudflare.com/client/v4/accounts/" + url.PathEscape(account) + "/workers"
	call := func(method, path, ctype string, body []byte) json.RawMessage {
		if err != nil {
			return nil
		}
		req, e := http.NewRequest(method, api+path, bytes.NewReader(body))
		if e != nil {
			err = e
			return nil
		}
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", ctype)
		client := &http.Client{Timeout: 30 * time.Second}
		res, e := client.Do(req)
		if e != nil {
			err = e
			return nil
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var r struct {
			Success bool
			Result  json.RawMessage
		}
		if json.Unmarshal(raw, &r) != nil || !r.Success {
			err = errors.New(res.Status + ": " + string(raw))
		}
		return r.Result
	}

	var sub struct{ Subdomain string }
	json.Unmarshal(call("GET", "/subdomain", "", nil), &sub)

	var b bytes.Buffer
	m := multipart.NewWriter(&b)
	meta, _ := json.Marshal(map[string]any{
		"main_module": "worker.js", "compatibility_date": "2026-01-01",
		"bindings": []map[string]string{{"type": "secret_text", "name": "UUID", "text": uuid}},
	})
	m.WriteField("metadata", string(meta))
	p, _ := m.CreatePart(textproto.MIMEHeader{
		"Content-Disposition": {`form-data; name="worker.js"; filename="worker.js"`},
		"Content-Type":        {"application/javascript+module"},
	})
	p.Write(workerJS)
	m.Close()
	call("PUT", "/scripts/"+name, m.FormDataContentType(), b.Bytes())
	call("POST", "/scripts/"+name+"/subdomain", "application/json", []byte(`{"enabled":true}`))

	if err == nil && sub.Subdomain == "" {
		err = errors.New("this account has no workers.dev subdomain yet")
	}
	return name + "." + sub.Subdomain + ".workers.dev", uuid, err
}
