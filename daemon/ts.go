// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	wgtun "github.com/tailscale/wireguard-go/tun"
	"tailscale.com/client/local"
	"tailscale.com/ipn"
	"tailscale.com/net/dnscache"
	"tailscale.com/net/tsaddr"
	"tailscale.com/tsnet"
	"tailscale.com/types/nettype"
	"tailscale.com/wgengine/netstack"
)

const tsStateDir = "tailscale"

type tsEngine struct {
	s      *tsnet.Server
	lc     *local.Client
	cfg    Config
	ifc    *tunIface
	u      *Underlay
	cancel context.CancelFunc
	ips    chan []netip.Addr // the latest addresses, for mirror
	exit   string            // why the exit node is not in use
	exitOK bool
}

func startTS(ctx context.Context, e env, cfg Config, u *Underlay) (engine, error) {
	// Tailscale resolves names through these two; the goggles have no /etc/resolv.conf
	r := u.resolver()
	net.DefaultResolver = r
	dnscache.Get().Forward = r

	dir := filepath.Join(e.data, tsStateDir)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithCancel(ctx)
	t := &tsEngine{cfg: cfg, u: u, cancel: cancel}
	quiet := func(string, ...any) {}
	if os.Getenv("TG_VPN_VERBOSE") != "" {
		quiet = logf
	}
	t.s = &tsnet.Server{Dir: dir, Hostname: cfg.Hostname, AuthKey: cfg.AuthKey, ControlURL: cfg.ControlURL,
		Logf: quiet, UserLogf: quiet}
	err := tunAvailable()
	var td wgtun.Device
	if err == nil {
		if td, err = wgtun.CreateTUN(tunName, 1280); err == nil {
			if t.ifc, err = newTunIface(tunName); err != nil {
				td.Close()
			}
		}
	}
	if err != nil {
		logf("Tailscale without a TUN interface: %v", err)
	} else {
		t.s.Tun = td
	}
	if err := t.start(ctx); err != nil {
		t.Close()
		return nil, err
	}
	return t, nil
}

func (t *tsEngine) start(ctx context.Context) error {
	if err := t.s.Start(); err != nil {
		return err
	}
	lc, err := t.s.LocalClient()
	if err != nil {
		return err
	}
	t.lc = lc
	in := &inbound{t.u.Addr}
	if t.cfg.Inbound {
		t.s.RegisterFallbackTCPHandler(func(_, dst netip.AddrPort) (func(net.Conn), bool) {
			return func(c net.Conn) {
				l, err := in.dialTCP(dst.Port())
				if err != nil {
					c.Close()
					return
				}
				pipe(c, l)
			}, true
		})
		if ns, ok := t.s.Sys().Netstack.Get().(*netstack.Impl); ok && t.ifc == nil {
			ns.GetUDPHandlerForFlow = func(_, dst netip.AddrPort) (func(nettype.ConnPacketConn), bool) {
				if !in.udpOpen(dst.Port()) {
					return nil, true
				}
				return func(c nettype.ConnPacketConn) { in.serveUDP(c, dst.Port()) }, true
			}
		}
	}
	_, err = lc.EditPrefs(ctx, &ipn.MaskedPrefs{
		Prefs:        ipn.Prefs{ShieldsUp: !t.cfg.Inbound, RouteAll: t.cfg.AcceptRoutes, CorpDNS: false},
		ShieldsUpSet: true, RouteAllSet: true, CorpDNSSet: true, ExitNodeIDSet: true, ExitNodeIPSet: true,
	})
	if err != nil {
		return err
	}
	if t.ifc != nil && t.cfg.Inbound {
		t.ips = make(chan []netip.Addr, 1)
		t.ips <- nil
		go in.mirror(ctx, func() []netip.Addr { a := <-t.ips; t.ips <- a; return a })
	}
	if err := serveSOCKS(ctx, t.s.Dial); err != nil {
		logf("no SOCKS proxy: %v", err)
	}
	return nil
}

func (t *tsEngine) Status(ctx context.Context) Status {
	s := Status{Tun: t.ifc != nil}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	st, err := t.lc.Status(ctx)
	if err != nil {
		s.Tone, s.Value, s.Detail = "amber", "Connecting", err.Error()
		return s
	}
	switch st.BackendState {
	case ipn.Running.String():
	case ipn.NeedsMachineAuth.String():
		s.Tone, s.Value, s.Detail = "amber", "Waiting for approval", "Approve the goggles in the Tailscale admin console"
		return s
	default:
		s.LoginURL = st.AuthURL
		s.Tone, s.Value, s.Detail = "amber", "Connecting", "Contacting Tailscale"
		if st.AuthURL != "" {
			s.Tone, s.Value, s.Detail = "blue", "Log in", "Open Log in to Tailscale and scan the code"
		} else if len(st.Health) > 0 {
			s.Detail = st.Health[0]
		}
		return s
	}
	for _, a := range st.TailscaleIPs {
		s.IPs = append(s.IPs, a.String())
	}
	if len(s.IPs) == 0 || st.Self == nil {
		s.Tone, s.Value, s.Detail = "amber", "Connecting", "No address yet"
		return s
	}
	routes := []netip.Prefix{tsaddr.CGNATRange(), tsaddr.TailscaleULARange()}
	for _, p := range st.Peer {
		if p.Online {
			s.Peers++
		}
		s.Rx += uint64(p.RxBytes)
		s.Tx += uint64(p.TxBytes)
		if t.cfg.AcceptRoutes && p.PrimaryRoutes != nil {
			routes = append(routes, p.PrimaryRoutes.AsSlice()...)
		}
	}
	t.setExit(ctx)
	if t.ifc != nil {
		if t.exitOK {
			routes = append(routes, netip.MustParsePrefix("0.0.0.0/0"))
		}
		var addrs []netip.Prefix
		for _, a := range st.TailscaleIPs {
			addrs = append(addrs, netip.PrefixFrom(a, a.BitLen()))
		}
		if err := t.ifc.set(addrs, routes); err != nil {
			s.Tone, s.Value, s.Detail = "red", "No address", err.Error()
			return s
		}
		if t.ips != nil {
			<-t.ips
			t.ips <- st.TailscaleIPs
		}
	}
	s.Name = strings.TrimSuffix(st.Self.DNSName, ".")
	s.Tone, s.Value, s.Detail = "green", "Connected", s.IPs[0]
	if t.exit != "" {
		s.Tone, s.Detail = "amber", "Exit node: "+t.exit
	}
	return s
}

// setExit chooses the exit node once the peers are known; it is tried until it works.
func (t *tsEngine) setExit(ctx context.Context) {
	if t.cfg.ExitNode == "" || t.exitOK {
		return
	}
	err := errors.New("needs routing rules this kernel does not have")
	if t.ifc == nil || t.u.Ruled {
		var st, e = t.lc.Status(ctx)
		if err = e; err == nil {
			p := ipn.NewPrefs()
			if err = p.SetExitNodeIP(t.cfg.ExitNode, st); err == nil {
				_, err = t.lc.EditPrefs(ctx, &ipn.MaskedPrefs{Prefs: ipn.Prefs{ExitNodeIP: p.ExitNodeIP, ExitNodeAllowLANAccess: true},
					ExitNodeIPSet: true, ExitNodeAllowLANAccessSet: true})
			}
		}
	}
	if err != nil {
		if t.exit != err.Error() {
			logf("exit node: %v", err)
		}
		t.exit = err.Error()
		return
	}
	t.exit, t.exitOK = "", true
}

func (t *tsEngine) Logout(ctx context.Context) {
	if err := t.lc.Logout(ctx); err != nil {
		logf("log out: %v", err)
	}
}

func (t *tsEngine) Close() {
	t.cancel()
	_ = t.s.Close()
}
