// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

// inbound lets VPN peers reach what the goggles offer on their Wi-Fi (Screen Cast, for example). It always
// connects to the Wi-Fi address, never to 127.0.0.1: a service that listens on loopback alone is not
// meant for others, on the VPN either.
type inbound struct {
	addr netip.Addr
}

func (in *inbound) dialTCP(port uint16) (net.Conn, error) {
	return net.DialTimeout("tcp", netip.AddrPortFrom(in.addr, port).String(), 3*time.Second)
}

// udpOpen: a socket on the goggles takes datagrams for this port on the Wi-Fi address.
func (in *inbound) udpOpen(port uint16) bool {
	for _, a := range procSockets("/proc/net/udp", "07") {
		if a.Port() == port && (a.Addr() == in.addr || a.Addr().IsUnspecified()) {
			return true
		}
	}
	for _, a := range procSockets("/proc/net/udp6", "07") {
		if a.Port() == port && a.Addr().IsUnspecified() {
			return true
		}
	}
	return false
}

const udpIdle = 2 * time.Minute

func (in *inbound) serveUDP(c net.Conn, port uint16) {
	defer c.Close()
	l, err := net.Dial("udp", netip.AddrPortFrom(in.addr, port).String())
	if err != nil {
		return
	}
	defer l.Close()
	var wg sync.WaitGroup
	copyUDP := func(dst, src net.Conn) {
		defer wg.Done()
		b := make([]byte, 65535)
		for {
			_ = src.SetReadDeadline(time.Now().Add(udpIdle))
			n, err := src.Read(b)
			if err != nil {
				dst.Close()
				return
			}
			if _, err = dst.Write(b[:n]); err != nil {
				src.Close()
				return
			}
		}
	}
	wg.Add(2)
	go copyUDP(l, c)
	copyUDP(c, l)
	wg.Wait()
}

type closeWriter interface{ CloseWrite() error }

// pipe joins two connections until both directions ended.
func pipe(a, b net.Conn) {
	var wg sync.WaitGroup
	one := func(dst, src net.Conn) {
		defer wg.Done()
		_, err := io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok && err == nil {
			_ = cw.CloseWrite()
			return
		}
		a.Close()
		b.Close()
	}
	wg.Add(2)
	go one(a, b)
	one(b, a)
	wg.Wait()
	a.Close()
	b.Close()
}

// procSockets lists the local addresses in /proc/net/{tcp,udp}[6] in one state ("0A": listening, "07": UDP).
func procSockets(path, state string) []netip.AddrPort {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil
	}
	return parseSockets(string(b), state)
}

func parseSockets(text, state string) []netip.AddrPort {
	var out []netip.AddrPort
	for _, l := range strings.Split(text, "\n") {
		f := strings.Fields(l)
		if len(f) < 4 || f[3] != state {
			continue
		}
		h, p, ok := strings.Cut(f[1], ":")
		port, err := strconv.ParseUint(p, 16, 16)
		if !ok || err != nil || len(h)%8 != 0 {
			continue
		}
		raw := make([]byte, 0, 16)
		for ; len(h) >= 8; h = h[8:] {
			w, err := strconv.ParseUint(h[:8], 16, 32) // each word in the CPU's order, little endian here
			if err != nil {
				break
			}
			raw = append(raw, byte(w), byte(w>>8), byte(w>>16), byte(w>>24))
		}
		if a, ok := netip.AddrFromSlice(raw); ok {
			out = append(out, netip.AddrPortFrom(a.Unmap(), uint16(port)))
		}
	}
	return out
}

// mirror does the same with a real TUN interface: there the kernel answers on the VPN address, but a service
// bound to the Wi-Fi address (Screen Cast) does not listen on it. Each such port is opened on the VPN address.
func (in *inbound) mirror(ctx context.Context, vpn func() []netip.Addr) {
	open := map[netip.AddrPort]net.Listener{}
	defer func() {
		for _, l := range open {
			l.Close()
		}
	}()
	for {
		want := map[netip.AddrPort]bool{}
		for _, s := range procSockets("/proc/net/tcp", "0A") {
			if s.Addr() == in.addr {
				for _, a := range vpn() {
					want[netip.AddrPortFrom(a, s.Port())] = true
				}
			}
		}
		for a, l := range open {
			if !want[a] {
				l.Close()
				delete(open, a)
			}
		}
		for a := range want {
			if open[a] != nil {
				continue
			}
			l, err := net.Listen("tcp", a.String())
			if err != nil {
				continue
			}
			open[a] = l
			go func() {
				for {
					c, err := l.Accept()
					if err != nil {
						return
					}
					go func() {
						s, err := in.dialTCP(a.Port())
						if err != nil {
							c.Close()
							return
						}
						pipe(c, s)
					}()
				}
			}()
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(2 * time.Second):
		}
	}
}

// ---- the way in for the goggles' programs without TUN: SOCKS5 on 127.0.0.1, CONNECT only ----

const socksAddr = "127.0.0.1:1055"

type dialFunc func(ctx context.Context, network, addr string) (net.Conn, error)

func serveSOCKS(ctx context.Context, dial dialFunc) error {
	l, err := net.Listen("tcp", socksAddr)
	if err != nil {
		return err
	}
	context.AfterFunc(ctx, func() { l.Close() })
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				if err := socksConn(ctx, c, dial); err != nil {
					c.Close()
				}
			}()
		}
	}()
	return nil
}

func socksConn(ctx context.Context, c net.Conn, dial dialFunc) error {
	_ = c.SetDeadline(time.Now().Add(20 * time.Second))
	b := make([]byte, 262)
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return err
	}
	if b[0] != 5 {
		return fmt.Errorf("SOCKS version %d", b[0])
	}
	if _, err := io.ReadFull(c, b[:b[1]]); err != nil {
		return err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return err
	}
	if _, err := io.ReadFull(c, b[:4]); err != nil {
		return err
	}
	fail := func(code byte) error {
		_, _ = c.Write([]byte{5, code, 0, 1, 0, 0, 0, 0, 0, 0})
		return fmt.Errorf("SOCKS error %d", code)
	}
	if b[1] != 1 {
		return fail(7)
	}
	var host string
	n := map[byte]int{1: 4, 4: 16}[b[3]]
	if b[3] == 3 {
		if _, err := io.ReadFull(c, b[:1]); err != nil {
			return err
		}
		n = int(b[0])
		if _, err := io.ReadFull(c, b[:n]); err != nil {
			return err
		}
		host = string(b[:n])
	} else if n == 0 {
		return fail(8)
	} else {
		if _, err := io.ReadFull(c, b[:n]); err != nil {
			return err
		}
		a, _ := netip.AddrFromSlice(b[:n])
		host = a.String()
	}
	if _, err := io.ReadFull(c, b[:2]); err != nil {
		return err
	}
	port := int(b[0])<<8 | int(b[1])
	dctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	r, err := dial(dctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return fail(4)
	}
	if _, err := c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		r.Close()
		return err
	}
	_ = c.SetDeadline(time.Time{})
	pipe(c, r)
	return nil
}
