//go:build debug

package internal

import (
	"flag"
	"log"
	"net/http"
	_ "net/http/pprof"
)

const UsageFlags = "[-debug] [-mdns-debug] [-localsend] [-ssdp] [-wsd]"

func RegisterDebugFlag() func() {
	debug := flag.Bool("debug", false, "Enable pprof server on /debug/pprof/")
	return func() {
		if *debug {
			go func() { log.Fatalf("pprof server failed: %v", http.ListenAndServe("localhost:6060", nil)) }()
		}
	}
}
