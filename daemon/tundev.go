// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"sync"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const tunName = "tgvpn0"

// tunAvailable says whether the kernel has TUN interfaces, and makes the device node when only that is missing.
func tunAvailable() error {
	if os.Getenv("TG_VPN_NO_TUN") != "" {
		return errors.New("turned off")
	}
	const node = "/dev/net/tun"
	if _, err := os.Stat(node); err != nil {
		b, _ := os.ReadFile("/proc/misc")
		have := false
		for _, l := range strings.Split(string(b), "\n") {
			f := strings.Fields(l)
			have = have || len(f) == 2 && f[1] == "tun"
		}
		if !have {
			return errors.New("the kernel has no TUN interfaces")
		}
		if err := os.MkdirAll("/dev/net", 0o755); err != nil {
			return err
		}
		if err := unix.Mknod(node, unix.S_IFCHR|0o600, int(unix.Mkdev(10, 200))); err != nil {
			return err
		}
	}
	f, err := os.OpenFile(node, os.O_RDWR, 0)
	if err != nil {
		return err
	}
	return f.Close()
}

// tunIface configures the interface once its device exists; it goes, routes included, when that is closed.
type tunIface struct {
	mu     sync.Mutex
	link   netlink.Link
	addrs  map[netip.Prefix]bool
	routes map[netip.Prefix]bool // false: refused, not tried again
}

func ipnet(p netip.Prefix) *net.IPNet {
	return &net.IPNet{IP: p.Addr().AsSlice(), Mask: net.CIDRMask(p.Bits(), p.Addr().BitLen())}
}

func newTunIface(name string) (*tunIface, error) {
	l, err := netlink.LinkByName(name)
	if err != nil {
		return nil, err
	}
	if err := netlink.LinkSetUp(l); err != nil {
		return nil, err
	}
	return &tunIface{link: l, addrs: map[netip.Prefix]bool{}, routes: map[netip.Prefix]bool{}}, nil
}

// splitDefault turns a default route into two halves, which win over any default route without replacing it.
func splitDefault(in []netip.Prefix) []netip.Prefix {
	var out []netip.Prefix
	for _, p := range in {
		switch {
		case p.Bits() > 0:
			out = append(out, p)
		case p.Addr().Is4():
			out = append(out, netip.MustParsePrefix("0.0.0.0/1"), netip.MustParsePrefix("128.0.0.0/1"))
		default:
			out = append(out, netip.MustParsePrefix("::/1"), netip.MustParsePrefix("8000::/1"))
		}
	}
	return out
}

// set brings the addresses and routes to what is asked. A network the goggles already have a route to keeps
// it: DJI's own links must not end up in the tunnel.
func (t *tunIface) set(addrs, routes []netip.Prefix) error {
	t.mu.Lock()
	defer t.mu.Unlock()
	var v4 error
	for _, a := range addrs {
		if t.addrs[a] {
			continue
		}
		err := netlink.AddrReplace(t.link, &netlink.Addr{IPNet: ipnet(netip.PrefixFrom(a.Addr(), a.Addr().BitLen()))})
		if err != nil && a.Addr().Is4() {
			v4 = fmt.Errorf("address %s: %w", a, err)
		}
		t.addrs[a] = true // IPv6 may be missing in the kernel
	}
	want := map[netip.Prefix]bool{}
	for _, r := range splitDefault(routes) {
		want[r] = true
	}
	for r, ok := range t.routes {
		if !want[r] {
			if ok {
				_ = netlink.RouteDel(&netlink.Route{LinkIndex: t.link.Attrs().Index, Dst: ipnet(r)})
			}
			delete(t.routes, r)
		}
	}
	for r := range want {
		if _, done := t.routes[r]; done {
			continue
		}
		err := netlink.RouteAdd(&netlink.Route{LinkIndex: t.link.Attrs().Index, Dst: ipnet(r), Scope: netlink.SCOPE_LINK})
		t.routes[r] = err == nil
		if err != nil {
			logf("no route to %s through the VPN: %v", r, err)
		}
	}
	return v4
}
