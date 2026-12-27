// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// WGConfig is a wg-quick configuration file, as WireGuard servers and VPN providers hand it out.
type WGConfig struct {
	PrivateKey string // hex
	ListenPort int
	MTU        int
	Addresses  []netip.Prefix
	DNS        []netip.Addr
	Peers      []WGPeer
	Ignored    []string // keys that are understood but not used here
}

type WGPeer struct {
	PublicKey, PresharedKey string // hex
	Endpoint                string // host:port, or empty
	AllowedIPs              []netip.Prefix
	Keepalive               int
}

func wgKey(v string) (string, error) {
	b, err := base64.StdEncoding.DecodeString(v)
	if err != nil || len(b) != 32 {
		return "", errors.New("is not a WireGuard key")
	}
	return hex.EncodeToString(b), nil
}

func wgInt(v string, lo, hi int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < lo || n > hi {
		return 0, fmt.Errorf("must be a number from %d to %d", lo, hi)
	}
	return n, nil
}

// wgPrefix takes an address with or without a prefix length.
func wgPrefix(v string) (netip.Prefix, error) {
	if !strings.Contains(v, "/") {
		a, err := netip.ParseAddr(v)
		if err != nil {
			return netip.Prefix{}, errors.New("is not an IP address")
		}
		return netip.PrefixFrom(a, a.BitLen()), nil
	}
	p, err := netip.ParsePrefix(v)
	if err != nil {
		return p, errors.New("is not an IP address")
	}
	return p, nil
}

func wgList(v string) []string {
	var out []string
	for _, s := range strings.Split(v, ",") {
		if s = strings.TrimSpace(s); s != "" {
			out = append(out, s)
		}
	}
	return out
}

// parseWG reads a wg-quick file. Errors name the line and the key but never the value: it may be a secret.
func parseWG(text string) (*WGConfig, error) {
	c := &WGConfig{MTU: 1420}
	section := ""
	var peer *WGPeer
	text = strings.TrimPrefix(text, "\ufeff")
	for i, line := range strings.Split(text, "\n") {
		if k := strings.IndexAny(line, "#;"); k >= 0 {
			line = line[:k]
		}
		if line = strings.TrimSpace(line); line == "" {
			continue
		}
		at := func(what string) error { return fmt.Errorf("line %d: %s", i+1, what) }
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(line)
			switch section {
			case "[interface]":
			case "[peer]":
				c.Peers = append(c.Peers, WGPeer{})
				peer = &c.Peers[len(c.Peers)-1]
			default:
				return nil, at("unknown section")
			}
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if !ok || section == "" {
			return nil, at("expected key = value inside [Interface] or [Peer]")
		}
		name := strings.TrimSpace(k)
		k, v = strings.ToLower(name), strings.TrimSpace(v)
		var err error
		if section == "[interface]" {
			switch k {
			case "privatekey":
				c.PrivateKey, err = wgKey(v)
			case "listenport":
				c.ListenPort, err = wgInt(v, 0, 65535)
			case "mtu":
				c.MTU, err = wgInt(v, 576, 1500)
			case "address":
				for _, s := range wgList(v) {
					var p netip.Prefix
					if p, err = wgPrefix(s); err != nil {
						break
					}
					c.Addresses = append(c.Addresses, p)
				}
			case "dns":
				for _, s := range wgList(v) {
					if a, e := netip.ParseAddr(s); e == nil { // the rest are search domains
						c.DNS = append(c.DNS, a)
					}
				}
			case "table", "preup", "postup", "predown", "postdown", "saveconfig", "fwmark":
				// commands from a file are never run on the goggles
				c.Ignored = append(c.Ignored, name)
			default:
				err = errors.New("is not a known setting")
			}
		} else {
			switch k {
			case "publickey":
				peer.PublicKey, err = wgKey(v)
			case "presharedkey":
				peer.PresharedKey, err = wgKey(v)
			case "endpoint":
				var port string
				if _, port, err = net.SplitHostPort(v); err == nil {
					_, err = wgInt(port, 1, 65535)
				}
				if err != nil {
					err = errors.New("must be host:port")
				}
				peer.Endpoint = v
			case "allowedips":
				for _, s := range wgList(v) {
					var p netip.Prefix
					if p, err = wgPrefix(s); err != nil {
						break
					}
					peer.AllowedIPs = append(peer.AllowedIPs, p.Masked())
				}
			case "persistentkeepalive":
				if strings.EqualFold(v, "off") {
					v = "0"
				}
				peer.Keepalive, err = wgInt(v, 0, 65535)
			default:
				err = errors.New("is not a known setting")
			}
		}
		if err != nil {
			return nil, at(name + " " + err.Error())
		}
	}
	switch {
	case c.PrivateKey == "":
		return nil, errors.New("PrivateKey is missing")
	case len(c.Addresses) == 0:
		return nil, errors.New("Address is missing")
	case len(c.Peers) == 0:
		return nil, errors.New("there is no [Peer]")
	}
	for i := range c.Peers {
		if c.Peers[i].PublicKey == "" {
			return nil, fmt.Errorf("peer %d has no PublicKey", i+1)
		}
	}
	return c, nil
}

// routes returns every peer's AllowedIPs once.
func (c *WGConfig) routes() []netip.Prefix {
	seen := map[netip.Prefix]bool{}
	var out []netip.Prefix
	for _, p := range c.Peers {
		for _, a := range p.AllowedIPs {
			if !seen[a] {
				seen[a] = true
				out = append(out, a)
			}
		}
	}
	return out
}

func (c *WGConfig) allows(a netip.Addr) bool {
	for _, p := range c.routes() {
		if p.Contains(a) {
			return true
		}
	}
	return false
}
