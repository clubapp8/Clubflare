package main

import (
	"bytes"
	"crypto/rand"
	_ "embed"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"os"
)

//go:embed worker.js
var workerJS []byte

// deploy uploads the worker to the user's own account and writes the config.
func deploy(args []string) {
	f := flag.NewFlagSet("deploy", flag.ExitOnError)
	account := f.String("account", os.Getenv("CF_ACCOUNT_ID"), "Cloudflare account id")
	name := f.String("name", "", "worker name (random if empty)")
	out := f.String("config", "clubflare.json", "config to write")
	f.Parse(args)
	token := os.Getenv("CF_API_TOKEN")
	if token == "" || *account == "" {
		log.Fatal("set CF_API_TOKEN and CF_ACCOUNT_ID")
	}
	u := make([]byte, 20)
	rand.Read(u)
	if *name == "" {
		*name = fmt.Sprintf("cf-%x", u[16:])
	}
	u[6], u[8] = u[6]&0x0f|0x40, u[8]&0x3f|0x80
	uuid := fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])

	api := "https://api.cloudflare.com/client/v4/accounts/" + *account + "/workers"
	call := func(method, path, ctype string, body []byte) json.RawMessage {
		req, _ := http.NewRequest(method, api+path, bytes.NewReader(body))
		req.Header.Set("Authorization", "Bearer "+token)
		req.Header.Set("Content-Type", ctype)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			log.Fatal(err)
		}
		defer res.Body.Close()
		raw, _ := io.ReadAll(res.Body)
		var r struct {
			Success bool
			Result  json.RawMessage
		}
		if json.Unmarshal(raw, &r) != nil || !r.Success {
			log.Fatal(errors.New(res.Status + ": " + string(raw)))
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
	call("PUT", "/scripts/"+*name, m.FormDataContentType(), b.Bytes())
	call("POST", "/scripts/"+*name+"/subdomain", "application/json", []byte(`{"enabled":true}`))

	cfg, _ := json.MarshalIndent(Config{
		Listen: "127.0.0.1:1819", Host: *name + "." + sub.Subdomain + ".workers.dev", UUID: uuid,
		CleanIPs: []string{}, Exits: map[string]string{}, Fragment: true,
	}, "", "  ")
	if err := os.WriteFile(*out, cfg, 0600); err != nil {
		log.Fatal(err)
	}
	log.Printf("DEPLOYED, config written to %s", *out)
}
