// Clubflare: headless SOCKS5 -> VLESS/WebSocket -> your own Cloudflare Worker.
package main

import (
	"flag"
	"log"
	"os"
)

type Config struct {
	Host     string            `json:"host"` // worker domain
	UUID     string            `json:"uuid"`
	CleanIPs []string          `json:"clean_ips"` // entry IPs; empty = DNS
	Exits    map[string]string `json:"exits"`     // name -> proxyip
	Exit     string            `json:"exit"`
	Fragment bool              `json:"fragment"`
	Plain    bool              `json:"plain"` // no TLS, local testing only
}

func main() {
	path := flag.String("config", "clubflare.json", "settings file (created if missing)")
	listen := flag.String("listen", "127.0.0.1:1819", "SOCKS5 address")
	api := flag.String("api", "127.0.0.1:1820", "control API address")
	flag.Parse()
	s, err := load(*path)
	if err != nil {
		log.Fatal(err)
	}
	if token := os.Getenv("CLUBFLARE_API_TOKEN"); token != "" {
		go func() { log.Fatal(s.serveAPI(*api, token)) }()
	} else {
		log.Print("control API off: CLUBFLARE_API_TOKEN is not set")
	}
	log.Fatal(serve(*listen, s))
}
