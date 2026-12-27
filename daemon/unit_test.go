// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/binary"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const testKey = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk="

func TestParseWG(t *testing.T) {
	c, err := parseWG("\ufeff[Interface]\r\nPrivateKey = " + testKey + "\r\nAddress = 10.0.0.2/24, fd00::2/64\r\nDNS = 10.0.0.1, lan\r\nMTU=1380\r\nPostUp = rm -rf /\r\n\r\n" +
		"[Peer] # home\nPublicKey=" + testKey + "\nPresharedKey = " + testKey + "\nEndpoint = home.example.org:51820\nAllowedIPs = 0.0.0.0/0, ::/0,192.168.1.7/24\nPersistentKeepalive = 25\n")
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Addresses) != 2 || len(c.DNS) != 1 || c.MTU != 1380 || len(c.Ignored) != 1 || len(c.Peers) != 1 {
		t.Fatalf("%+v", c)
	}
	p := c.Peers[0]
	if p.Endpoint != "home.example.org:51820" || len(p.AllowedIPs) != 3 || p.AllowedIPs[2].String() != "192.168.1.0/24" || p.Keepalive != 25 || len(p.PresharedKey) != 64 {
		t.Fatalf("%+v", p)
	}
	if !c.allows(netip.MustParseAddr("8.8.8.8")) {
		t.Fatal("full tunnel")
	}
	ok := "[Interface]\nPrivateKey=" + testKey + "\nAddress=10.0.0.2\n[Peer]\nPublicKey=" + testKey + "\n"
	if _, err := parseWG(ok); err != nil {
		t.Fatal(err)
	}
	for name, bad := range map[string]string{
		"empty": "", "no peer": "[Interface]\nPrivateKey=" + testKey + "\nAddress=10.0.0.2\n",
		"secret": strings.Replace(ok, testKey, "SECRETSECRET", 1), "endpoint": ok + "Endpoint=1.2.3.4\n", "port": ok + "Endpoint=a:99999\n",
		"ips": ok + "AllowedIPs=10.0.0.0/40\n", "injected": ok + "Foo=1\n", "outside": "PrivateKey=" + testKey,
	} {
		if _, err := parseWG(bad); err == nil {
			t.Errorf("%s: accepted", name)
		} else if strings.Contains(err.Error(), "SECRET") {
			t.Errorf("%s: the error shows the value: %v", name, err)
		}
	}
}

func TestConfig(t *testing.T) {
	p := filepath.Join(t.TempDir(), "vpn.conf")
	if c, err := loadConfig(p); err != nil || c != defaultConfig() {
		t.Fatal(c, err)
	}
	os.WriteFile(p, []byte("mode=wireguard\ninbound=0\nhostname=\nauthkey=tskey=x\nset_clock=0\nmode=junk\n"), 0o600)
	c, err := loadConfig(p)
	if err != nil || c.Mode != "wireguard" || c.Inbound || c.SetClock || c.Hostname != "goggles" || c.AuthKey != "tskey=x" {
		t.Fatalf("%+v %v", c, err)
	}
}

func dhcpAnswer(q []byte, kind byte, opts ...byte) []byte {
	a := make([]byte, 240)
	copy(a, q[:240])
	a[0] = 2
	a = append(append(a, 0, 53, 1, kind), opts...)
	return append(a, 255)
}

func TestDHCP(t *testing.T) {
	q := dhcpPacket(dhcpDiscover, 7, net.HardwareAddr{2, 0, 0, 0, 0, 1}, netip.MustParseAddr("10.0.0.9"))
	good := dhcpAnswer(q, dhcpOffer, 3, 4, 10, 0, 0, 1, 6, 8, 1, 1, 1, 1, 9, 9, 9, 9)
	gw, dns, ok := parseDHCP(good, 7)
	if !ok || gw.String() != "10.0.0.1" || len(dns) != 2 {
		t.Fatal(gw, dns, ok)
	}
	if _, _, ok := parseDHCP(good, 8); ok {
		t.Fatal("another question's answer")
	}
	if _, _, ok := parseDHCP(dhcpAnswer(q, 6, 3, 4, 10, 0, 0, 1), 7); ok {
		t.Fatal("NAK")
	}
	for i := range good { // cut short anywhere: no panic
		parseDHCP(good[:i], 7)
	}
	parseDHCP(dhcpAnswer(q, dhcpAck, 3, 200, 1), 7)
}

func TestSockets(t *testing.T) {
	got := parseSockets("  sl  local_address rem_address   st\n   0: 0200A8C0:1F90 00000000:0000 0A 0\n   1: 0100007F:0035 00000000:0000 07 0\n"+
		"   2: 00000000000000000000000001000000:0016 0:0 0A 0\n", "0A")
	if len(got) != 2 || got[0].String() != "192.168.0.2:8080" || got[1].String() != "[::1]:22" {
		t.Fatal(got)
	}
}

func TestClockOffset(t *testing.T) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer pc.Close()
	go func() {
		b := make([]byte, 64)
		for {
			_, a, err := pc.ReadFrom(b)
			if err != nil {
				return
			}
			r := make([]byte, 48)
			r[0], r[1] = 4<<3|4, 2
			copy(r[24:32], b[40:48])
			binary.BigEndian.PutUint32(r[40:], uint32(time.Now().Add(time.Hour).Unix()+ntpEpoch))
			pc.WriteTo(r, a)
		}
	}()
	off, err := sntpOffset(context.Background(), &net.Dialer{}, pc.LocalAddr().String())
	if err != nil || (off-time.Hour).Abs() > 2*time.Second {
		t.Fatal(off, err)
	}
}

func TestSplitDefault(t *testing.T) {
	if s := splitDefault([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0"), netip.MustParsePrefix("10.0.0.0/8")}); len(s) != 3 || s[1].String() != "128.0.0.0/1" {
		t.Fatal(s)
	}
}
