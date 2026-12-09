package main

import (
	"context"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/kemchenj/bonjour-reflector/internal"
	"github.com/kemchenj/bonjour-reflector/internal/protocol"
)

func parseInterfaceArgs(args []string) ([2]string, error) {
	if len(args) != 2 {
		return [2]string{}, fmt.Errorf("expected two distinct interface names (e.g. en0 vlan0)")
	}
	a, b := strings.TrimSpace(args[0]), strings.TrimSpace(args[1])
	if a == "" || b == "" || a == b {
		return [2]string{}, fmt.Errorf("interfaces must be two distinct, nonempty names")
	}
	return [2]string{a, b}, nil
}

func main() {
	log.SetFlags(log.LstdFlags | log.Lmicroseconds | log.Lmsgprefix)
	log.SetPrefix("   ")

	startDebug := internal.RegisterDebugFlag()
	mdnsDebug := flag.Bool("mdns-debug", false, "Include received mDNS records, multicast destinations and DNS details in live logs")
	localSend := flag.Bool("localsend", false, "Also reflect LocalSend IPv4 multicast discovery (224.0.0.167:53317); requires root or CAP_NET_RAW")
	ssdp := flag.Bool("ssdp", false, "Also reflect SSDP/UPnP/DLNA IPv4 multicast discovery (239.255.255.250:1900); requires root or CAP_NET_RAW")
	wsd := flag.Bool("wsd", false, "Also reflect WS-Discovery IPv4 multicast discovery (239.255.255.250:3702); requires root or CAP_NET_RAW")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: %s %s <ifaceA> <ifaceB>\n", os.Args[0], internal.UsageFlags)
		flag.PrintDefaults()
	}
	flag.Parse()

	names, err := parseInterfaceArgs(flag.Args())
	if err != nil {
		log.Fatalf("Invalid arguments: %v", err)
	}
	startDebug()

	ep, err := internal.NewEndpoints(names)
	if err != nil {
		log.Fatal(err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	logger := internal.NewAsyncLogger(os.Stderr, 1024)
	rt := protocol.Runtime{
		Endpoints: ep,
		Logger:    logger,
		Debug:     *mdnsDebug,
	}

	protos := []protocol.Protocol{protocol.NewMDNS()}
	if *localSend {
		protos = append(protos, protocol.NewLocalSend())
	}
	if *ssdp {
		protos = append(protos, protocol.NewSSDP())
	}
	if *wsd {
		protos = append(protos, protocol.NewWSD())
	}

	runners := make([]protocol.Runner, 0, len(protos))
	closeAll := func() {
		for _, r := range runners {
			r.Close()
		}
	}
	for _, p := range protos {
		r, err := p.Open(ctx, rt)
		if err != nil {
			closeAll()
			logger.Close()
			log.Fatalf("Could not start %s: %v", p.Name(), err)
		}
		runners = append(runners, r)
	}

	go ep.RefreshLoop(ctx, 30*time.Second)

	var wg sync.WaitGroup
	errCh := make(chan error, len(runners))
	for _, r := range runners {
		wg.Add(1)
		go func(r protocol.Runner) {
			defer wg.Done()
			if err := r.Run(ctx); err != nil {
				errCh <- err
				stop()
			}
		}(r)
	}

	<-ctx.Done()
	closeAll()
	wg.Wait()
	logger.Close()

	select {
	case err := <-errCh:
		log.Fatal(err)
	default:
	}
}
