// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip"
	"gvisor.dev/gvisor/pkg/tcpip/adapters/gonet"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/link/channel"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv4"
	"gvisor.dev/gvisor/pkg/tcpip/network/ipv6"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
	"gvisor.dev/gvisor/pkg/tcpip/transport/icmp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/tcp"
	"gvisor.dev/gvisor/pkg/tcpip/transport/udp"
	"gvisor.dev/gvisor/pkg/waiter"
)

// stackTun is WireGuard's network interface where the kernel has no TUN: a TCP/IP stack in this program.
// What arrives for our tunnel address is handed to the goggles' own services (inbound), and programs reach the
// tunnel through the SOCKS proxy (dial).
type stackTun struct {
	ep     *channel.Endpoint
	st     *stack.Stack
	events chan tun.Event
	mtu    int
	ctx    context.Context
	cancel context.CancelFunc
	once   sync.Once
}

const stackNIC = 1

func newStackTun(addrs []netip.Prefix, mtu int, in *inbound) (*stackTun, error) {
	ctx, cancel := context.WithCancel(context.Background())
	t := &stackTun{ep: channel.New(512, uint32(mtu), ""), events: make(chan tun.Event, 1), mtu: mtu, ctx: ctx, cancel: cancel}
	t.st = stack.New(stack.Options{
		NetworkProtocols:   []stack.NetworkProtocolFactory{ipv4.NewProtocol, ipv6.NewProtocol},
		TransportProtocols: []stack.TransportProtocolFactory{tcp.NewProtocol, udp.NewProtocol, icmp.NewProtocol4, icmp.NewProtocol6},
		HandleLocal:        true,
	})
	sack := tcpip.TCPSACKEnabled(true)
	t.st.SetTransportProtocolOption(tcp.ProtocolNumber, &sack)
	if e := t.st.CreateNIC(stackNIC, t.ep); e != nil {
		cancel()
		return nil, fmt.Errorf("network stack: %v", e)
	}
	for _, p := range addrs {
		proto, all := ipv4.ProtocolNumber, header.IPv4EmptySubnet
		if p.Addr().Is6() {
			proto, all = ipv6.ProtocolNumber, header.IPv6EmptySubnet
		}
		e := t.st.AddProtocolAddress(stackNIC, tcpip.ProtocolAddress{Protocol: proto,
			AddressWithPrefix: tcpip.AddrFromSlice(p.Addr().AsSlice()).WithPrefix()}, stack.AddressProperties{})
		if e != nil {
			cancel()
			return nil, fmt.Errorf("address %s: %v", p, e)
		}
		t.st.AddRoute(tcpip.Route{Destination: all, NIC: stackNIC})
	}
	if in != nil {
		t.st.SetTransportProtocolHandler(tcp.ProtocolNumber, tcp.NewForwarder(t.st, 0, 128, func(r *tcp.ForwarderRequest) {
			local, err := in.dialTCP(r.ID().LocalPort)
			if err != nil {
				r.Complete(true)
				return
			}
			var wq waiter.Queue
			ep, e := r.CreateEndpoint(&wq)
			r.Complete(e != nil)
			if e != nil {
				local.Close()
				return
			}
			pipe(gonet.NewTCPConn(&wq, ep), local)
		}).HandlePacket)
		t.st.SetTransportProtocolHandler(udp.ProtocolNumber, udp.NewForwarder(t.st, func(r *udp.ForwarderRequest) bool {
			port := r.ID().LocalPort
			if !in.udpOpen(port) {
				return false // answered as unreachable
			}
			var wq waiter.Queue
			ep, e := r.CreateEndpoint(&wq)
			if e != nil {
				return true
			}
			go in.serveUDP(gonet.NewUDPConn(&wq, ep), port)
			return true
		}).HandlePacket)
	}
	t.events <- tun.EventUp
	return t, nil
}

func (t *stackTun) dial(ctx context.Context, network string, to netip.AddrPort) (net.Conn, error) {
	proto := ipv4.ProtocolNumber
	if to.Addr().Is6() {
		proto = ipv6.ProtocolNumber
	}
	fa := tcpip.FullAddress{NIC: stackNIC, Addr: tcpip.AddrFromSlice(to.Addr().AsSlice()), Port: to.Port()}
	switch network {
	case "tcp", "tcp4", "tcp6":
		return gonet.DialContextTCP(ctx, t.st, fa, proto)
	case "udp", "udp4", "udp6":
		return gonet.DialUDP(t.st, nil, &fa, proto)
	}
	return nil, errors.New("unsupported network " + network)
}

func (t *stackTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	pkt := t.ep.ReadContext(t.ctx)
	if pkt == nil {
		return 0, os.ErrClosed
	}
	defer pkt.DecRef()
	v := pkt.ToView()
	defer v.Release()
	n, err := v.Read(bufs[0][offset:])
	sizes[0] = n
	return 1, err
}

func (t *stackTun) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		p := b[offset:]
		if len(p) == 0 {
			continue
		}
		pkt := stack.NewPacketBuffer(stack.PacketBufferOptions{Payload: buffer.MakeWithData(p)})
		switch p[0] >> 4 {
		case 4:
			t.ep.InjectInbound(ipv4.ProtocolNumber, pkt)
		case 6:
			t.ep.InjectInbound(ipv6.ProtocolNumber, pkt)
		}
		pkt.DecRef()
	}
	return len(bufs), nil
}

func (t *stackTun) Close() error {
	t.once.Do(func() {
		t.cancel()
		t.st.Close()
		t.ep.Close()
		close(t.events)
	})
	return nil
}

func (t *stackTun) File() *os.File           { return nil }
func (t *stackTun) MTU() (int, error)        { return t.mtu, nil }
func (t *stackTun) Name() (string, error)    { return "userspace", nil }
func (t *stackTun) Events() <-chan tun.Event { return t.events }
func (t *stackTun) BatchSize() int           { return 1 }
