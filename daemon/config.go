// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"bufio"
	"os"
	"strings"
)

// Config is the mod's settings (mod.json "config"). The goggles store only the keys someone set, so the
// defaults are repeated here; test/vpn.test.ts checks that both agree.
type Config struct {
	Mode         string // tailscale | wireguard
	Inbound      bool
	Hostname     string
	AuthKey      string
	ControlURL   string
	ExitNode     string
	AcceptRoutes bool
	SetClock     bool
}

func defaultConfig() Config {
	return Config{Mode: "tailscale", Inbound: true, Hostname: "goggles", SetClock: true}
}

// loadConfig reads the goggles' key=value settings file; a missing file means the defaults.
func loadConfig(path string) (Config, error) {
	c := defaultConfig()
	f, err := os.Open(path)
	if os.IsNotExist(err) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		k, v, ok := strings.Cut(sc.Text(), "=")
		if !ok {
			continue
		}
		v = strings.TrimSpace(v)
		on := v == "1" || v == "true" || v == "on"
		switch strings.TrimSpace(k) {
		case "mode":
			if v == "wireguard" || v == "tailscale" {
				c.Mode = v
			}
		case "inbound":
			c.Inbound = on
		case "hostname":
			if v != "" {
				c.Hostname = v
			}
		case "authkey":
			c.AuthKey = v
		case "control_url":
			c.ControlURL = v
		case "exit_node":
			c.ExitNode = v
		case "accept_routes":
			c.AcceptRoutes = on
		case "set_clock":
			c.SetClock = on
		}
	}
	return c, sc.Err()
}
