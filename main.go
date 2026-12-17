// Clubflare: headless SOCKS5 -> VLESS/WebSocket -> your own Cloudflare Worker.
package main

import (
	"encoding/json"
	"flag"
	"log"
	"os"
)

type Config struct {
	Listen   string            `json:"listen"`
	Host     string            `json:"host"` // worker domain
	UUID     string            `json:"uuid"`
	CleanIPs []string          `json:"clean_ips"` // entry IPs; empty = DNS
	Exits    map[string]string `json:"exits"`     // name -> proxyip
	Exit     string            `json:"exit"`
	Fragment bool              `json:"fragment"`
	Plain    bool              `json:"plain"` // no TLS, local testing only
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "deploy" {
		deploy(os.Args[2:])
		return
	}
	path := flag.String("config", "clubflare.json", "config file")
	exit := flag.String("exit", "", "exit name from config")
	flag.Parse()
	raw, err := os.ReadFile(*path)
	if err != nil {
		log.Fatal(err)
	}
	c := Config{Listen: "127.0.0.1:1819", Fragment: true}
	if err := json.Unmarshal(raw, &c); err != nil {
		log.Fatal(err)
	}
	if *exit != "" {
		c.Exit = *exit
	}
	if _, ok := c.Exits[c.Exit]; c.Exit != "" && !ok {
		log.Fatalf("unknown exit %q", c.Exit)
	}
	log.Fatal(serve(c))
}
