// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
	"tailscale.com/tsconst"
)

// The way out to the internet. The Network mod joins a Wi-Fi network but leaves the goggles without a gateway
// or DNS, so nothing on them talks to the internet by accident. This keeps it so: the gateway goes into a
// routing table of our own that only marked sockets, the VPN's, use. Where the kernel has no such rules, a
// default route with a poor metric goes into the main table while the VPN runs.

const (
	vpnTable = 52719
	vpnPref  = 5270
	// Tailscale's own sockets carry this mark already
	bypassMark = tsconst.LinuxBypassMarkNum
	bypassMask = tsconst.LinuxFwmarkMaskNum
)

type Link struct {
	Iface string
	Addr  netip.Addr
}

var errNoLink = errors.New("the Network mod is off")
var errHotspot = errors.New("Network is a hotspot")

func procStart(pid string) string {
	b, err := os.ReadFile("/proc/" + pid + "/stat")
	if err != nil {
		return ""
	}
	i := bytes.LastIndexByte(b, ')')
	f := strings.Fields(string(b[i+1:]))
	if len(f) < 20 || f[0] == "Z" {
		return ""
	}
	return f[19]
}

// readLink reads the Network mod's state file (its README, "State file").
func readLink(runRoot string) (Link, error) {
	b, err := os.ReadFile(filepath.Join(runRoot, "network", "network.state"))
	if err != nil {
		return Link{}, errNoLink
	}
	kv := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(l, "="); ok {
			kv[k] = v
		}
	}
	if kv["state"] != "up" || kv["pid"] == "" || kv["start"] == "" || procStart(kv["pid"]) != kv["start"] {
		return Link{}, errNoLink
	}
	if kv["mode"] == "hotspot" {
		return Link{}, errHotspot
	}
	a, err := netip.ParseAddr(kv["address"])
	if err != nil || !a.Is4() || kv["interface"] == "" {
		return Link{}, errNoLink
	}
	return Link{Iface: kv["interface"], Addr: a}, nil
}

func markSocket(network, address string, c syscall.RawConn) error {
	var err error
	if e := c.Control(func(fd uintptr) {
		err = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, bypassMark)
	}); e != nil {
		return e
	}
	return err
}

// Underlay is the gateway in use, and what must be undone.
type Underlay struct {
	Link
	Gateway netip.Addr
	DNS     []netip.Addr
	Ruled   bool // only marked sockets use the gateway
	mainRt  *netlink.Route
}

func (u *Underlay) dialer() *net.Dialer {
	return &net.Dialer{Timeout: 10 * time.Second, Control: markSocket}
}

// resolver asks the DNS servers of the joined network, past the tunnel.
func (u *Underlay) resolver() *net.Resolver {
	next := 0
	return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
		s := u.DNS[next%len(u.DNS)]
		next++
		return u.dialer().DialContext(ctx, network, netip.AddrPortFrom(s, 53).String())
	}}
}

func ifacePrefix(l netlink.Link, a netip.Addr) netip.Prefix {
	addrs, _ := netlink.AddrList(l, netlink.FAMILY_V4)
	for _, x := range addrs {
		if ip, ok := netip.AddrFromSlice(x.IP.To4()); ok && ip == a {
			n, _ := x.Mask.Size()
			return netip.PrefixFrom(a, n)
		}
	}
	return netip.PrefixFrom(a, 24)
}

func upUnderlay(ctx context.Context, lk Link) (*Underlay, error) {
	cleanupRoutes()
	l, err := netlink.LinkByName(lk.Iface)
	if err != nil {
		return nil, fmt.Errorf("no interface %s: %w", lk.Iface, err)
	}
	u := &Underlay{Link: lk}
	pfx := ifacePrefix(l, lk.Addr)
	u.Gateway, u.DNS, err = askDHCP(ctx, lk, l.Attrs().HardwareAddr)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		u.Gateway = pfx.Masked().Addr().Next() // phones and home routers have the first address
		logf("no DHCP answer about the gateway (%v), trying %s", err, u.Gateway)
	}
	if len(u.DNS) == 0 {
		u.DNS = []netip.Addr{u.Gateway}
	}
	rt := &netlink.Route{LinkIndex: l.Attrs().Index, Gw: u.Gateway.AsSlice(), Table: vpnTable, Flags: int(netlink.FLAG_ONLINK)}
	if err := u.rule(rt); err == nil {
		u.Ruled = true
	} else {
		cleanupRoutes()
		logf("no routing rule for the VPN alone (%v): default route while it runs", err)
		main := *rt
		main.Table, main.Priority = unix.RT_TABLE_MAIN, vpnPref
		if err := netlink.RouteReplace(&main); err != nil {
			return nil, fmt.Errorf("cannot add a route to the gateway: %w", err)
		}
		u.mainRt = &main
	}
	logf("network %s on %s, gateway %s, DNS %v", lk.Addr, lk.Iface, u.Gateway, u.DNS)
	return u, nil
}

func sysctlInt(p string) int {
	b, _ := os.ReadFile("/proc/sys/net/ipv4/conf/" + p)
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

func (u *Underlay) rule(rt *netlink.Route) error {
	// with a reverse path check the answers would be dropped: the main table does not know the gateway
	if n := max(sysctlInt("all/rp_filter"), sysctlInt(u.Iface+"/rp_filter")); n != 0 {
		return fmt.Errorf("rp_filter is %d", n)
	}
	if err := netlink.RouteReplace(rt); err != nil {
		return err
	}
	if err := netlink.RuleAdd(vpnRule()); err != nil {
		return err
	}
	got, err := netlink.RouteGetWithOptions(net.IPv4(192, 0, 2, 1), &netlink.RouteGetOptions{Mark: bypassMark})
	if err != nil {
		return err
	}
	if len(got) == 0 || !got[0].Gw.Equal(rt.Gw) {
		return errors.New("the rule has no effect")
	}
	return nil
}

func vpnRule() *netlink.Rule {
	r := netlink.NewRule()
	r.Family, r.Priority, r.Table, r.Mark = netlink.FAMILY_V4, vpnPref, vpnTable, bypassMark
	m := uint32(bypassMask)
	r.Mask = &m
	return r
}

// cleanupRoutes removes what a run left behind, also one that crashed. Everything of ours is recognisable:
// the table number, and in the main table the metric.
func cleanupRoutes() {
	for i := 0; i < 8 && netlink.RuleDel(vpnRule()) == nil; i++ {
	}
	for _, f := range []*netlink.Route{{Table: vpnTable}, {Table: unix.RT_TABLE_MAIN, Priority: vpnPref}} {
		mask := uint64(netlink.RT_FILTER_TABLE)
		if f.Priority != 0 {
			mask |= netlink.RT_FILTER_PRIORITY
		}
		rts, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, f, mask)
		for i := range rts {
			_ = netlink.RouteDel(&rts[i])
		}
	}
}

func (u *Underlay) close() {
	cleanupRoutes()
}

// hostRoute keeps one address off a full tunnel where marked sockets have no table of their own.
func (u *Underlay) hostRoute(a netip.Addr) error {
	if u.Ruled || !a.Is4() || u.mainRt == nil {
		return nil
	}
	r := *u.mainRt
	r.Dst = &net.IPNet{IP: a.AsSlice(), Mask: net.CIDRMask(32, 32)}
	return netlink.RouteReplace(&r)
}

// ---- the gateway, from DHCP: the Network mod does not record it ----

const (
	dhcpDiscover, dhcpOffer, dhcpAck, dhcpInform = 1, 2, 5, 8
)

func dhcpPacket(kind byte, xid uint32, mac net.HardwareAddr, a netip.Addr) []byte {
	p := make([]byte, 240, 300)
	p[0], p[1], p[2] = 1, 1, 6
	binary.BigEndian.PutUint32(p[4:], xid)
	if kind == dhcpInform {
		copy(p[12:], a.AsSlice())
	} else {
		p[10] = 0x80 // answer by broadcast: the address on offer may be another one
	}
	copy(p[28:44], mac)
	copy(p[236:], []byte{99, 130, 83, 99})
	p = append(p, 53, 1, kind, 55, 3, 1, 3, 6)
	if kind == dhcpDiscover {
		p = append(append(p, 50, 4), a.AsSlice()...)
	}
	p = append(p, 255)
	for len(p) < 300 {
		p = append(p, 0)
	}
	return p
}

// parseDHCP takes the router and the DNS servers from an OFFER or ACK that answers xid.
func parseDHCP(p []byte, xid uint32) (gw netip.Addr, dns []netip.Addr, ok bool) {
	if len(p) < 244 || p[0] != 2 || binary.BigEndian.Uint32(p[4:]) != xid || !bytes.Equal(p[236:240], []byte{99, 130, 83, 99}) {
		return
	}
	kind := byte(0)
	for o := p[240:]; len(o) > 0 && o[0] != 255; {
		if o[0] == 0 {
			o = o[1:]
			continue
		}
		if len(o) < 2 || len(o) < 2+int(o[1]) {
			return
		}
		v := o[2 : 2+int(o[1])]
		switch {
		case o[0] == 53 && len(v) == 1:
			kind = v[0]
		case o[0] == 3 && len(v) >= 4:
			gw = netip.AddrFrom4([4]byte(v[:4]))
		case o[0] == 6:
			for ; len(v) >= 4; v = v[4:] {
				dns = append(dns, netip.AddrFrom4([4]byte(v[:4])))
			}
		}
		o = o[2+int(o[1]):]
	}
	return gw, dns, (kind == dhcpOffer || kind == dhcpAck) && gw.IsValid() && !gw.IsUnspecified()
}

// askDHCP asks which gateway and DNS servers the network has, without taking or changing a lease: by INFORM,
// which answers straight to our address, and by a DISCOVER whose offer is not accepted.
func askDHCP(ctx context.Context, lk Link, mac net.HardwareAddr) (netip.Addr, []netip.Addr, error) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		var err error
		if e := c.Control(func(fd uintptr) {
			s := int(fd)
			err = errors.Join(unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_REUSEADDR, 1),
				unix.SetsockoptInt(s, unix.SOL_SOCKET, unix.SO_BROADCAST, 1),
				unix.SetsockoptString(s, unix.SOL_SOCKET, unix.SO_BINDTODEVICE, lk.Iface))
		}); e != nil {
			return e
		}
		return err
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:68")
	if err != nil {
		return netip.Addr{}, nil, err
	}
	defer pc.Close()
	var r [4]byte
	_, _ = rand.Read(r[:])
	xid := binary.BigEndian.Uint32(r[:])
	to := &net.UDPAddr{IP: net.IPv4bcast, Port: 67}
	buf := make([]byte, 1500)
	for try := 0; try < 6 && ctx.Err() == nil; try++ {
		kind := byte(dhcpInform)
		if try%2 == 1 {
			kind = dhcpDiscover
		}
		if _, err = pc.WriteTo(dhcpPacket(kind, xid, mac, lk.Addr), to); err != nil {
			return netip.Addr{}, nil, err
		}
		_ = pc.SetReadDeadline(time.Now().Add(1200 * time.Millisecond))
		for {
			n, _, e := pc.ReadFrom(buf)
			if e != nil {
				break
			}
			if gw, dns, ok := parseDHCP(buf[:n], xid); ok {
				return gw, dns, nil
			}
		}
	}
	return netip.Addr{}, nil, errors.New("timed out")
}

func ruleWorks() error {
	rules, err := netlink.RuleList(netlink.FAMILY_V4)
	if err != nil {
		return err
	}
	if len(rules) == 0 {
		return errors.New("the kernel has no routing rules")
	}
	return nil
}
