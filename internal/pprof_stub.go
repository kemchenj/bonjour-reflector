//go:build !debug

package internal

const UsageFlags = "[-mdns-debug] [-localsend] [-ssdp] [-wsd]"

func RegisterDebugFlag() func() {
	return func() {}
}
