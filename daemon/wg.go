// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun"
)

const wgConfFile = "wg.conf"

// a handshake is renewed every two minutes while there is traffic
const wgStale = 190 * time.Second

type wgEngine struct {
	c      *WGConfig
	u      *Underlay
	dev    *device.Device
	st     *stackTun // nil with a real TUN interface
	cancel context.CancelFunc

	mu       sync.Mutex
	resolved time.Time
	bad      string // an endpoint name that does not resolve
}

func startWG(ctx context.Context, e env, cfg Config, u *Underlay) (engine, error) {
	b, err := os.ReadFile(filepath.Join(e.data, wgConfFile))
	if os.IsNotExist(err) {
		return nil, fatal("No WireGuard config", "Add it in the web app: Mods, VPN")
	}
	if err != nil {
		return nil, err
	}
	c, err := parseWG(string(b))
	if err != nil {
		return nil, fatal("Bad WireGuard config", err.Error())
	}
	for _, k := range c.Ignored {
		logf("wg.conf: %s is ignored", k)
	}
	ctx, cancel := context.WithCancel(ctx)
	w := &wgEngine{c: c, u: u, cancel: cancel}
	if err := w.start(ctx, cfg); err != nil {
		w.Close()
		return nil, err
	}
	return w, nil
}

func (w *wgEngine) start(ctx context.Context, cfg Config) error {
	var in *inbound
	if cfg.Inbound {
		in = &inbound{w.u.Addr}
	}
	var td tun.Device
	var ifc *tunIface
	err := tunAvailable()
	if err == nil && !cfg.Inbound {
		err = errors.New("other devices are kept out")
	}
	if err == nil {
		if td, err = tun.CreateTUN(tunName, w.c.MTU); err == nil {
			if ifc, err = newTunIface(tunName); err != nil {
				td.Close()
			}
		}
	}
	if err != nil {
		logf("WireGuard without a TUN interface: %v", err)
		if w.st, err = newStackTun(w.c.Addresses, w.c.MTU, in); err != nil {
			return err
		}
		td = w.st
	}
	w.dev = device.NewDevice(td, conn.NewDefaultBind(), &device.Logger{Verbosef: device.DiscardLogf,
		Errorf: func(f string, a ...any) { logf("wireguard: "+f, a...) }})
	set := fmt.Sprintf("private_key=%s\nfwmark=%d\nlisten_port=%d\nreplace_peers=true\n", w.c.PrivateKey, bypassMark, w.c.ListenPort)
	for _, p := range w.c.Peers {
		set += "public_key=" + p.PublicKey + "\n"
		if p.PresharedKey != "" {
			set += "preshared_key=" + p.PresharedKey + "\n"
		}
		ka := p.Keepalive
		if ka == 0 && p.Endpoint != "" {
			ka = 25 // the goggles are behind a phone's NAT and must stay reachable
		}
		set += fmt.Sprintf("persistent_keepalive_interval=%d\nreplace_allowed_ips=true\n", ka)
		for _, a := range p.AllowedIPs {
			set += "allowed_ip=" + a.String() + "\n"
		}
	}
	if err := w.dev.IpcSet(set); err != nil {
		return fmt.Errorf("wireguard: %w", err)
	}
	w.resolve(ctx)
	if err := w.dev.Up(); err != nil {
		return err
	}
	if ifc != nil {
		if err := ifc.set(w.c.Addresses, w.c.routes()); err != nil {
			return err
		}
		go in.mirror(ctx, func() []netip.Addr {
			var a []netip.Addr
			for _, p := range w.c.Addresses {
				a = append(a, p.Addr())
			}
			return a
		})
	}
	if err := serveSOCKS(ctx, w.dial); err != nil {
		logf("no SOCKS proxy: %v", err)
	}
	return nil
}

// resolve looks up the endpoints, and again while a peer does not answer: a home connection's address changes.
func (w *wgEngine) resolve(ctx context.Context) {
	bad := ""
	for _, a := range w.u.DNS {
		_ = w.u.hostRoute(a)
	}
	for _, p := range w.c.Peers {
		if p.Endpoint == "" {
			continue
		}
		host, port, _ := net.SplitHostPort(p.Endpoint)
		a, err := netip.ParseAddr(host)
		if err != nil {
			rctx, cancel := context.WithTimeout(ctx, 8*time.Second)
			var ips []netip.Addr
			ips, err = w.u.resolver().LookupNetIP(rctx, "ip4", host)
			cancel()
			if err != nil || len(ips) == 0 {
				bad = "Cannot find " + host
				logf("cannot resolve %s: %v", host, err)
				continue
			}
			a = ips[0].Unmap()
		}
		if err := w.u.hostRoute(a); err != nil {
			logf("route to %s: %v", a, err)
		}
		n, _ := strconv.Atoi(port)
		if err := w.dev.IpcSet(fmt.Sprintf("public_key=%s\nupdate_only=true\nendpoint=%s\n", p.PublicKey, netip.AddrPortFrom(a, uint16(n)))); err != nil {
			logf("endpoint %s: %v", a, err)
		}
	}
	w.mu.Lock()
	w.resolved, w.bad = time.Now(), bad
	w.mu.Unlock()
}

func (w *wgEngine) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	a, err := netip.ParseAddr(host)
	if err != nil {
		ips, err := w.resolverFor().LookupNetIP(ctx, "ip4", host)
		if err != nil {
			return nil, err
		}
		a = ips[0].Unmap()
	}
	n, err := strconv.ParseUint(port, 10, 16)
	if err != nil {
		return nil, err
	}
	to := netip.AddrPortFrom(a, uint16(n))
	if !w.c.allows(a) {
		return w.u.dialer().DialContext(ctx, network, to.String())
	}
	if w.st == nil {
		return (&net.Dialer{}).DialContext(ctx, network, to.String())
	}
	return w.st.dial(ctx, network, to)
}

// resolverFor: names through the tunnel's DNS when the config names one, as wg-quick does.
func (w *wgEngine) resolverFor() *net.Resolver {
	for _, s := range w.c.DNS {
		if w.c.allows(s) {
			return &net.Resolver{PreferGo: true, Dial: func(ctx context.Context, network, _ string) (net.Conn, error) {
				return w.dial(ctx, network, netip.AddrPortFrom(s, 53).String())
			}}
		}
	}
	return w.u.resolver()
}

type wgPeerState struct {
	handshake time.Time
	rx, tx    uint64
}

func parseWGState(s string) []wgPeerState {
	var out []wgPeerState
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		k, v, _ := strings.Cut(sc.Text(), "=")
		if k == "public_key" {
			out = append(out, wgPeerState{})
		}
		if len(out) == 0 {
			continue
		}
		p := &out[len(out)-1]
		switch k {
		case "last_handshake_time_sec":
			if n, _ := strconv.ParseInt(v, 10, 64); n > 0 {
				p.handshake = time.Unix(n, 0)
			}
		case "rx_bytes":
			p.rx, _ = strconv.ParseUint(v, 10, 64)
		case "tx_bytes":
			p.tx, _ = strconv.ParseUint(v, 10, 64)
		}
	}
	return out
}

func (w *wgEngine) Status(ctx context.Context) Status {
	s := Status{Tun: w.st == nil}
	for _, a := range w.c.Addresses {
		s.IPs = append(s.IPs, a.Addr().String())
	}
	raw, err := w.dev.IpcGet()
	if err != nil {
		s.Tone, s.Value, s.Detail = "red", "Stopped", err.Error()
		return s
	}
	live := 0
	peers := parseWGState(raw)
	for _, p := range peers {
		s.Rx += p.rx
		s.Tx += p.tx
		if !p.handshake.IsZero() && time.Since(p.handshake) < wgStale {
			live++
		}
	}
	s.Peers = live
	w.mu.Lock()
	bad, again := w.bad, time.Since(w.resolved) > 30*time.Second
	w.mu.Unlock()
	if live > 0 {
		s.Tone, s.Value, s.Detail = "green", "Connected", s.IPs[0]
		return s
	}
	if again {
		w.resolve(ctx)
	}
	s.Tone, s.Value, s.Detail = "amber", "Connecting", "The WireGuard server does not answer yet"
	if bad != "" {
		s.Detail = bad
	}
	return s
}

func (w *wgEngine) Logout(context.Context) {}

func (w *wgEngine) Close() {
	w.cancel()
	if w.dev != nil {
		w.dev.Close()
	}
	if w.st != nil {
		w.st.Close()
	}
}
