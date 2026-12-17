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
	// Optional fragment tuning (used only when fragment is true). Absent = the old fixed behavior:
	// 40-byte pieces, 5 ms apart, only the first write (the ClientHello).
	FragLen      []int  `json:"frag_len,omitempty"`      // [min,max] bytes per piece (1..1000)
	FragInterval []int  `json:"frag_interval,omitempty"` // [min,max] milliseconds between pieces (0..1000)
	FragMode     string `json:"frag_mode,omitempty"`     // "first" (default): cut every piece; "sni": also cut in the middle of the server name
	// Optional TLS overrides; both default to what the connection used before (SNI = host, ALPN = http/1.1).
	// The HTTP Host header always stays `host`, and the Worker's certificate is still checked against `host`.
	SNI  string   `json:"sni,omitempty"`
	ALPN []string `json:"alpn,omitempty"`
	// Optional performance features, both off by default (see warm.go).
	Keepalive int  `json:"keepalive,omitempty"` // seconds (5..120): ping an idle tunnel; 0/absent = off
	Warm      int  `json:"warm,omitempty"`      // 0..2 ready-to-use connections kept for faster starts; 0/absent = off
	Plain     bool `json:"plain"`               // no TLS, local testing only
}

func main() {
	path := flag.String("config", "clubflare.json", "settings file (created if missing)")
	listen := flag.String("listen", "127.0.0.1:1819", "SOCKS5 address")
	api := flag.String("api", "127.0.0.1:1820", "control API address")
	echListen := flag.String("ech-listen", "", "loopback address for the ECH gateway to api.cloudflare.com (off when empty), e.g. 127.0.0.1:1825")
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
	if *echListen != "" {
		go func() { log.Fatal(serveECH(*echListen)) }()
	}
	log.Fatal(serve(*listen, s))
}
