//go:build !debug

package main

const usageFlags = "[-mdns-debug] [-localsend]"

func registerDebugFlag() func() {
	return func() {}
}
