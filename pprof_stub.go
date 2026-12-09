//go:build !debug

package main

const usageFlags = "[-mdns-debug] [-localsend] [-ssdp] [-wsd]"

func registerDebugFlag() func() {
	return func() {}
}
