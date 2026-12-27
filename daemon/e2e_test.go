// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http/httptest"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/dns/dnsmessage"
	"golang.org/x/sys/unix"
	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"tailscale.com/tsnet"
	"tailscale.com/tstest/integration"
	"tailscale.com/tstest/integration/testcontrol"
)

// The whole program against a small internet: this test's network namespace is the phone's hotspot (gateway,
// DHCP, DNS) with a server behind it, a second namespace is the goggles. Needs root.

const (
	gwIP, gogglesIP, serverIP = "10.77.0.1", "10.77.0.2", "203.0.113.5"
)

func TestMain(m *testing.M) {
	switch {
	case os.Getenv("VPND_CHILD") != "": // vpnd itself
		os.Args = append(os.Args[:1], strings.Fields(os.Getenv("VPND_CHILD"))[1:]...)
		main()
		return
	case os.Getenv("VPND_NETNS") == "" && os.Getuid() == 0:
		c := exec.Command(os.Args[0], os.Args[1:]...)
		c.Env = append(os.Environ(), "VPND_NETNS=1")
		c.Stdout, c.Stderr = os.Stdout, os.Stderr
		c.SysProcAttr = &syscall.SysProcAttr{Cloneflags: syscall.CLONE_NEWNET}
		if err := c.Run(); err != nil {
			fmt.Println("in a network namespace:", err)
			os.Exit(1)
		}
		return
	}
	if os.Getenv("VPND_NETNS") != "" {
		if l, err := netlink.LinkByName("lo"); err == nil {
			_ = netlink.LinkSetUp(l)
		}
	}
	os.Exit(m.Run())
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

func setAddr(t testing.TB, name string, addrs ...string) {
	l, err := netlink.LinkByName(name)
	must(t, err)
	must(t, netlink.LinkSetUp(l))
	for _, a := range addrs {
		x, err := netlink.ParseAddr(a)
		must(t, err)
		must(t, netlink.AddrReplace(l, x))
	}
}

type goggles struct {
	t    *testing.T
	do   chan func()
	env  env
	cmd  *exec.Cmd
	done chan error
}

// in runs f on the thread that lives in the goggles' namespace.
func (g *goggles) in(f func()) {
	d := make(chan struct{})
	g.do <- func() { defer close(d); f() }
	<-d
}

func echoTCP(l net.Listener) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go func() { io.Copy(c, c); c.Close() }()
	}
}

func echoUDP(pc net.PacketConn) {
	b := make([]byte, 2000)
	for {
		n, a, err := pc.ReadFrom(b)
		if err != nil {
			return
		}
		pc.WriteTo(b[:n], a)
	}
}

func newGoggles(t *testing.T) *goggles {
	if os.Getenv("VPND_NETNS") == "" {
		t.Skip("needs root")
	}
	g := &goggles{t: t, do: make(chan func())}
	ns := make(chan string)
	go func() {
		runtime.LockOSThread() // never unlocked: the thread ends with its namespace
		if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
			panic(err)
		}
		ns <- fmt.Sprintf("/proc/%d/task/%d/ns/net", os.Getpid(), unix.Gettid())
		for f := range g.do {
			f()
		}
	}()
	f, err := os.Open(<-ns)
	must(t, err)
	defer f.Close()
	setAddr(t, "lo", serverIP+"/32")
	must(t, netlink.LinkAdd(&netlink.Veth{LinkAttrs: netlink.LinkAttrs{Name: "ap0"}, PeerName: "wlan0"}))
	p, err := netlink.LinkByName("wlan0")
	must(t, err)
	must(t, netlink.LinkSetNsFd(p, int(f.Fd())))
	setAddr(t, "ap0", gwIP+"/24")
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(func() {
		cancel()
		if l, err := netlink.LinkByName("ap0"); err == nil {
			netlink.LinkDel(l)
		}
		close(g.do)
	})
	g.in(func() {
		setAddr(t, "lo")
		setAddr(t, "wlan0", gogglesIP+"/24")
		// Screen Cast's kind of service, one for the goggles alone, and a UDP one
		a, err := net.Listen("tcp", gogglesIP+":7000")
		must(t, err)
		go echoTCP(a)
		b, err := net.Listen("tcp", "127.0.0.1:7001")
		must(t, err)
		go echoTCP(b)
		u, err := net.ListenPacket("udp4", "0.0.0.0:7002")
		must(t, err)
		go echoUDP(u)
		context.AfterFunc(ctx, func() { a.Close(); b.Close(); u.Close() })
	})
	serveDHCP(t, ctx)
	serveDNS(t, ctx)
	d := t.TempDir()
	g.env = env{run: d + "/run/vpn", data: d + "/data/vpn", runRoot: d + "/run", config: d + "/vpn.conf"}
	for _, x := range []string{g.env.run, g.env.data, d + "/run/network"} {
		must(t, os.MkdirAll(x, 0o755))
	}
	g.link("join")
	return g
}

func (g *goggles) link(mode string) {
	pid := fmt.Sprint(os.Getpid())
	must(g.t, publish(g.env.runRoot+"/network/network.state", []byte("state=up\nlink=wifi\nmode="+mode+"\npid="+pid+"\nstart="+procStart(pid)+
		"\ninterface=wlan0\naddress="+gogglesIP+"\n"), 0o644))
}

// strict: a kernel setting under which vpnd cannot keep its gateway to itself.
func (g *goggles) strict() {
	g.in(func() { must(g.t, os.WriteFile("/proc/sys/net/ipv4/conf/wlan0/rp_filter", []byte("1"), 0o644)) })
}

func (g *goggles) start(extra ...string) {
	pid := fmt.Sprint(os.Getpid())
	g.done = make(chan error, 1)
	g.in(func() {
		bin := "/proc/self/exe"
		if b := os.Getenv("VPND_BIN"); b != "" { // the program as it ships: build-daemon.sh with its tags
			bin = b
		}
		g.cmd = exec.Command(bin)
		g.cmd.Env = append(append(cleanEnv(), "VPND_CHILD=vpnd", "TG_RUN_DIR="+g.env.run, "TG_DATA_DIR="+g.env.data, "TG_RUN_ROOT="+g.env.runRoot,
			"TG_CONFIG_FILE="+g.env.config, "TG_VPN_OWNER="+pid, "TG_VPN_OWNER_START="+procStart(pid)), extra...)
		g.cmd.Stderr = os.Stderr
		must(g.t, g.cmd.Start())
	})
	go func() { g.done <- g.cmd.Wait() }()
	g.t.Cleanup(func() {
		g.cmd.Process.Kill()
		if g.t.Failed() || os.Getenv("VPND_LOG") != "" {
			b, _ := os.ReadFile(g.env.run + "/vpn.log")
			g.t.Logf("vpn.log:\n%s", b)
		}
	})
}

func (g *goggles) waitFor(what string, ok func(Status) bool) Status {
	g.t.Helper()
	var s Status
	for end := time.Now().Add(40 * time.Second); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		b, _ := os.ReadFile(g.env.run + "/vpn.json")
		if s = (Status{}); json.Unmarshal(b, &s) == nil && ok(s) {
			return s
		}
	}
	g.t.Fatalf("not %s: %+v", what, s)
	return s
}

func green(s Status) bool { return s.Tone == "green" }

// stop ends vpnd and checks that nothing of it is left in the goggles' network.
func (g *goggles) stop() {
	g.t.Helper()
	g.cmd.Process.Signal(syscall.SIGTERM)
	select {
	case err := <-g.done:
		must(g.t, err)
	case <-time.After(10 * time.Second):
		g.t.Fatal("vpnd does not stop")
	}
	if _, err := os.Stat(g.env.run + "/vpn.json"); err == nil {
		g.t.Error("status left")
	}
	g.in(func() {
		rules, _ := netlink.RuleList(netlink.FAMILY_V4)
		if len(rules) != 3 {
			g.t.Errorf("rules left: %v", rules)
		}
		rts, _ := netlink.RouteListFiltered(netlink.FAMILY_V4, &netlink.Route{}, netlink.RT_FILTER_TABLE)
		for _, r := range rts {
			if r.Table == vpnTable || r.Table == unix.RT_TABLE_MAIN && r.Scope != netlink.SCOPE_LINK {
				g.t.Errorf("route left: %v", r)
			}
		}
	})
}

func serveDHCP(t *testing.T, ctx context.Context) {
	lc := net.ListenConfig{Control: func(_, _ string, c syscall.RawConn) error {
		return c.Control(func(fd uintptr) {
			unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_BROADCAST, 1)
			unix.SetsockoptString(int(fd), unix.SOL_SOCKET, unix.SO_BINDTODEVICE, "ap0")
		})
	}}
	pc, err := lc.ListenPacket(ctx, "udp4", "0.0.0.0:67")
	must(t, err)
	context.AfterFunc(ctx, func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, _, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			if n < 243 || b[242] != dhcpDiscover {
				continue // a phone that ignores INFORM
			}
			pc.WriteTo(dhcpAnswer(b[:n], dhcpOffer, 3, 4, 10, 77, 0, 1, 6, 4, 10, 77, 0, 1), &net.UDPAddr{IP: net.IPv4bcast, Port: 68})
		}
	}()
}

func serveDNS(t *testing.T, ctx context.Context) {
	pc, err := net.ListenPacket("udp4", gwIP+":53")
	must(t, err)
	context.AfterFunc(ctx, func() { pc.Close() })
	go func() {
		b := make([]byte, 1500)
		for {
			n, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			var m dnsmessage.Message
			if m.Unpack(b[:n]) != nil || len(m.Questions) != 1 {
				continue
			}
			q := m.Questions[0]
			r := dnsmessage.Message{Header: dnsmessage.Header{ID: m.ID, Response: true, RCode: dnsmessage.RCodeNameError}, Questions: m.Questions}
			if q.Name.String() == "home.test." {
				r.RCode = dnsmessage.RCodeSuccess
				if q.Type == dnsmessage.TypeA {
					r.Answers = []dnsmessage.Resource{{Header: dnsmessage.ResourceHeader{Name: q.Name, Type: q.Type, Class: q.Class, TTL: 1},
						Body: &dnsmessage.AResource{A: [4]byte{203, 0, 113, 5}}}}
				}
			}
			out, _ := r.Pack()
			pc.WriteTo(out, a)
		}
	}()
}

type dialer func(ctx context.Context, network, addr string) (net.Conn, error)

func roundTrip(d dialer, network, addr string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := d(ctx, network, addr)
	if err != nil {
		return err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(5 * time.Second))
	msg := []byte(strings.Repeat("goggles!", 100))
	if _, err := c.Write(msg); err != nil {
		return err
	}
	b := make([]byte, len(msg))
	if _, err := io.ReadFull(c, b); err != nil {
		return err
	}
	if string(b) != string(msg) {
		return fmt.Errorf("got %q", b)
	}
	return nil
}

func (g *goggles) reach(d dialer, ip string) {
	g.t.Helper()
	var err error
	for i := 0; i < 5; i++ {
		if err = roundTrip(d, "tcp", ip+":7000"); err == nil {
			break
		}
		time.Sleep(time.Second)
	}
	must(g.t, err)
	if err := roundTrip(d, "udp", ip+":7002"); err != nil {
		g.t.Error("udp:", err)
	}
	if roundTrip(d, "tcp", ip+":7001") == nil {
		g.t.Error("a loopback service is reachable over the VPN")
	}
}

// socks opens addr from a program on the goggles through the proxy.
func (g *goggles) socks(addr string) (err error) {
	host, port, _ := net.SplitHostPort(addr)
	g.in(func() {
		err = roundTrip(func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := net.Dial("tcp", socksAddr)
			if err != nil {
				return nil, err
			}
			var p uint16
			fmt.Sscan(port, &p)
			c.Write(append(append([]byte{5, 1, 0, 5, 1, 0, 3, byte(len(host))}, host...), byte(p>>8), byte(p)))
			b := make([]byte, 12)
			c.SetDeadline(time.Now().Add(8 * time.Second))
			if _, err := io.ReadFull(c, b); err != nil {
				return nil, err
			}
			if b[3] != 0 {
				return nil, fmt.Errorf("SOCKS answer %d", b[3])
			}
			return c, nil
		}, "tcp", addr)
	})
	return err
}

func newKey(t *testing.T, seed byte) (priv, pub string) {
	k := make([]byte, 32)
	for i := range k {
		k[i] = seed
	}
	k[0] &= 248
	k[31] = k[31]&127 | 64
	p, err := curve25519.X25519(k, curve25519.Basepoint)
	must(t, err)
	return base64.StdEncoding.EncodeToString(k), base64.StdEncoding.EncodeToString(p)
}

func hexKey(k string) string {
	b, _ := base64.StdEncoding.DecodeString(k)
	return hex.EncodeToString(b)
}

// home is the WireGuard server.
func home(t *testing.T) (st *stackTun, conf string) {
	sk, sp := newKey(t, 3)
	ck, cp := newKey(t, 9)
	l, err := net.Listen("tcp", gwIP+":8000")
	must(t, err)
	go echoTCP(l)
	st, err = newStackTun([]netip.Prefix{netip.MustParsePrefix("10.9.0.1/24")}, 1420, &inbound{netip.MustParseAddr(gwIP)})
	must(t, err)
	d := device.NewDevice(st, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "home "))
	must(t, d.IpcSet("private_key="+hexKey(sk)+"\nlisten_port=51820\npublic_key="+hexKey(cp)+"\nallowed_ip=10.9.0.2/32\n"))
	must(t, d.Up())
	t.Cleanup(func() { d.Close(); l.Close() })
	return st, "[Interface]\nPrivateKey = " + ck + "\nAddress = 10.9.0.2/24\n[Peer]\nPublicKey = " + sp + "\nEndpoint = home.test:51820\nAllowedIPs = "
}

func (g *goggles) set(s string) { must(g.t, publish(g.env.config, []byte(s), 0o644)) }

func testWG(t *testing.T, allowed string, tun, strict bool, extra ...string) {
	g := newGoggles(t)
	if strict {
		g.strict()
	}
	st, conf := home(t)
	g.set("mode=wireguard\nset_clock=0\n")
	g.start(extra...)
	g.waitFor("asking for a config", func(s Status) bool { return s.Value == "No WireGuard config" })
	must(t, publish(g.env.data+"/wg.conf", []byte(conf+allowed+"\n"), 0o644))
	s := g.waitFor("connected", green)
	if s.Tun != tun {
		t.Fatalf("tun: %v", s.Tun)
	}
	d := func(ctx context.Context, n, a string) (net.Conn, error) {
		return st.dial(ctx, n, netip.MustParseAddrPort(a))
	}
	time.Sleep(2500 * time.Millisecond) // the ports are mirrored every two seconds
	g.reach(d, "10.9.0.2")
	must(t, g.socks("10.9.0.1:8000"))
	if tun {
		var err error
		g.in(func() { err = roundTrip((&net.Dialer{Timeout: 5 * time.Second}).DialContext, "tcp", "10.9.0.1:8000") })
		must(t, err)
	}
	// Wi-Fi gone and back
	os.Remove(g.env.runRoot + "/network/network.state")
	g.waitFor("waiting", func(s Status) bool { return s.Value == "Waiting for Wi-Fi" })
	g.link("hotspot")
	g.waitFor("explaining the hotspot", func(s Status) bool { return s.Value == "Network is a hotspot" })
	g.link("join")
	g.waitFor("connected again", green)
	if !tun {
		g.set("mode=wireguard\nset_clock=0\ninbound=0\n")
		time.Sleep(2500 * time.Millisecond)
		g.waitFor("connected without inbound", green)
		if roundTrip(d, "tcp", "10.9.0.2:7000") == nil {
			t.Error("reachable with inbound off")
		}
		must(t, g.socks("10.9.0.1:8000"))
	}
	g.stop()
}

func TestWireGuardUserspace(t *testing.T) { testWG(t, "10.9.0.0/24", false, false, "TG_VPN_NO_TUN=1") }
func TestWireGuardTun(t *testing.T)       { needTun(t); testWG(t, "10.9.0.0/24", true, false) }
func TestWireGuardTunFull(t *testing.T)   { needTun(t); testWG(t, "0.0.0.0/0, ::/0", true, false) }
func TestWireGuardStrict(t *testing.T)    { needTun(t); testWG(t, "0.0.0.0/0", true, true) }

func needTun(t *testing.T) {
	if err := tunAvailable(); err != nil {
		t.Skip(err)
	}
}

func testTS(t *testing.T, tun, strict bool, extra ...string) {
	g := newGoggles(t)
	if strict {
		g.strict()
	}
	control := &testcontrol.Server{DERPMap: integration.RunDERPAndSTUN(t, func(string, ...any) {}, serverIP), RequireAuth: true, Logf: func(string, ...any) {}}
	l, err := net.Listen("tcp", serverIP+":0")
	must(t, err)
	control.HTTPTestServer = httptest.NewUnstartedServer(control)
	control.HTTPTestServer.Listener.Close()
	control.HTTPTestServer.Listener = l
	control.HTTPTestServer.Start()
	t.Cleanup(control.HTTPTestServer.Close)
	url := control.HTTPTestServer.URL
	g.set("control_url=" + url + "\nset_clock=0\nhostname=fpv\n")
	g.start(extra...)
	s := g.waitFor("asking to log in", func(s Status) bool { return s.LoginURL != "" })
	if fi, _ := os.Stat(g.env.run + "/vpn.json"); fi.Mode().Perm() != 0o600 {
		t.Error("the login link is readable by others")
	}
	if !control.CompleteAuth(s.LoginURL) {
		t.Fatal("login refused: " + s.LoginURL)
	}
	s = g.waitFor("connected", green)
	if s.Tun != tun {
		t.Fatalf("tun: %v", s.Tun)
	}

	control.RequireAuth = false
	peer := &tsnet.Server{Dir: t.TempDir(), Hostname: "pc", ControlURL: url, Logf: func(string, ...any) {}, UserLogf: func(string, ...any) {}}
	defer peer.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, err = peer.Up(ctx)
	must(t, err)
	pl, err := peer.Listen("tcp", ":8000")
	must(t, err)
	go echoTCP(pl)
	g.reach(peer.Dial, s.IPs[0])
	pip, _ := peer.TailscaleIPs()
	must(t, g.socks(pip.String()+":8000"))
	if tun {
		var err error
		g.in(func() {
			err = roundTrip((&net.Dialer{Timeout: 5 * time.Second}).DialContext, "tcp", pip.String()+":8000")
		})
		must(t, err)
	}
	g.stop()

	// the login is kept
	g.start(extra...)
	s2 := g.waitFor("connected again", green)
	if s2.IPs[0] != s.IPs[0] {
		t.Errorf("another address: %v %v", s.IPs, s2.IPs)
	}
	must(t, os.WriteFile(filepath.Join(g.env.run, "logout"), nil, 0o600))
	g.waitFor("logged out", func(s Status) bool { return !green(s) })
	g.stop()
}

func TestTailscaleUserspace(t *testing.T) { testTS(t, false, false, "TG_VPN_NO_TUN=1") }
func TestTailscaleTun(t *testing.T)       { needTun(t); testTS(t, true, false) }
func TestTailscaleStrict(t *testing.T)    { testTS(t, false, true, "TG_VPN_NO_TUN=1") }

// cleanEnv leaves out a proxy of the machine that runs the tests.
func cleanEnv() (out []string) {
	for _, v := range os.Environ() {
		if !strings.Contains(strings.ToLower(strings.SplitN(v, "=", 2)[0]), "_proxy") {
			out = append(out, v)
		}
	}
	return out
}
