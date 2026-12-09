package internal

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sync/atomic"
	"time"
)

type IfaceState struct {
	Name  string
	Index int
	MTU   int
}

type LocalIPSnapshot struct {
	Addrs    map[netip.Addr]struct{}
	IPv4     [2][4]byte
	IPv4Nets [2][]netip.Prefix
	HasIPv4  [2]bool
}

type Endpoints struct {
	Ifs   [2]IfaceState
	Local atomic.Pointer[LocalIPSnapshot]
}

func NewEndpoints(names [2]string) (*Endpoints, error) {
	ep := &Endpoints{}
	for i, name := range names {
		ifi, err := net.InterfaceByName(name)
		if err != nil {
			return nil, err
		}
		if ifi.MTU < 68 {
			return nil, fmt.Errorf("interface %s has invalid MTU %d", name, ifi.MTU)
		}
		ep.Ifs[i] = IfaceState{
			Name:  ifi.Name,
			Index: ifi.Index,
			MTU:   ifi.MTU,
		}
	}
	if err := ep.Refresh(); err != nil {
		return nil, err
	}
	snap := ep.Local.Load()
	if !snap.HasIPv4[0] || !snap.HasIPv4[1] {
		return nil, fmt.Errorf("both %s and %s must have an IPv4 address configured", names[0], names[1])
	}
	return ep, nil
}

func (ep *Endpoints) Refresh() error {
	snap := &LocalIPSnapshot{Addrs: make(map[netip.Addr]struct{}, 8)}
	prev := ep.Local.Load()
	for i := range 2 {
		ifi, err := net.InterfaceByIndex(ep.Ifs[i].Index)
		if err != nil {
			return err
		}
		addrs, err := ifi.Addrs()
		if err != nil {
			return err
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			addr, ok := netip.AddrFromSlice(ipNet.IP)
			if !ok {
				continue
			}
			addr = addr.Unmap().WithZone("")
			snap.Addrs[addr] = struct{}{}
			if addr.Is4() {
				if ones, bits := ipNet.Mask.Size(); bits == 32 && ones > 0 {
					snap.IPv4Nets[i] = append(snap.IPv4Nets[i], netip.PrefixFrom(addr, ones).Masked())
				}
				if !snap.HasIPv4[i] {
					snap.IPv4[i] = addr.As4()
					snap.HasIPv4[i] = true
				}
			}
		}
		if !snap.HasIPv4[i] && prev != nil && prev.HasIPv4[i] {
			snap.IPv4[i], snap.HasIPv4[i] = prev.IPv4[i], true
		}
		if len(snap.IPv4Nets[i]) == 0 && prev != nil && len(prev.IPv4Nets[i]) > 0 {
			snap.IPv4Nets[i] = prev.IPv4Nets[i]
		}
	}
	ep.Local.Store(snap)
	return nil
}

func (ep *Endpoints) RefreshLoop(ctx context.Context, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			_ = ep.Refresh()
		}
	}
}

func (ep *Endpoints) IsLocalIP(addr netip.Addr) bool {
	_, ok := ep.Local.Load().Addrs[addr.Unmap().WithZone("")]
	return ok
}

func (ep *Endpoints) InIPv4Subnet(idx int, addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	if !addr.Is4() {
		return false
	}
	for _, p := range ep.Local.Load().IPv4Nets[idx] {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func (ep *Endpoints) PeerFor(inIfIndex int) (srcIdx, dstIdx int, ok bool) {
	switch inIfIndex {
	case ep.Ifs[0].Index:
		return 0, 1, true
	case ep.Ifs[1].Index:
		return 1, 0, true
	default:
		return 0, 0, false
	}
}

// ShouldReflectSourceIPv4 returns the source IPv4 address if it belongs exclusively
// to srcIdx's local IPv4 subnet and is not one of the reflector host's own IPs.
func (ep *Endpoints) ShouldReflectSourceIPv4(srcIdx, dstIdx int, srcAddr netip.Addr) ([4]byte, bool) {
	addr := srcAddr.Unmap().WithZone("")
	if !addr.Is4() || ep.IsLocalIP(addr) {
		return [4]byte{}, false
	}
	if !ep.InIPv4Subnet(srcIdx, addr) || ep.InIPv4Subnet(dstIdx, addr) {
		return [4]byte{}, false
	}
	return addr.As4(), true
}
