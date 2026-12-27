// SPDX-License-Identifier: AGPL-3.0-or-later

package main

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"net/http"
	"time"

	"golang.org/x/sys/unix"
)

// The goggles have no time server. A clock far off breaks Tailscale's TLS (certificates look expired or not
// yet valid), and one behind its last handshake makes a WireGuard server refuse the goggles.

const clockSlack = 2 * time.Minute

const ntpEpoch = 2208988800

func ntpTime(b []byte) time.Time {
	s, f := binary.BigEndian.Uint32(b), binary.BigEndian.Uint32(b[4:])
	return time.Unix(int64(s)-ntpEpoch, int64(f)*1e9>>32)
}

// sntpOffset is how far the server's clock is ahead of ours.
func sntpOffset(ctx context.Context, d *net.Dialer, addr string) (time.Duration, error) {
	c, err := d.DialContext(ctx, "udp4", addr)
	if err != nil {
		return 0, err
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	req := make([]byte, 48)
	req[0] = 4<<3 | 3
	t0 := time.Now()
	binary.BigEndian.PutUint64(req[40:], uint64(t0.UnixNano())) // echoed: ties the answer to this question
	if _, err = c.Write(req); err != nil {
		return 0, err
	}
	b := make([]byte, 128)
	n, err := c.Read(b)
	rtt := time.Since(t0)
	if err != nil {
		return 0, err
	}
	if n < 48 || b[0]&7 != 4 || b[1] == 0 || b[1] > 15 || string(b[24:32]) != string(req[40:48]) {
		return 0, errors.New("bad time answer")
	}
	return ntpTime(b[40:48]).Sub(t0.Add(rtt / 2)), nil
}

func httpOffset(ctx context.Context, u *Underlay) (time.Duration, error) {
	d := u.dialer()
	d.Resolver = u.resolver()
	hc := &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{DialContext: d.DialContext, DisableKeepAlives: true},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, err := http.NewRequestWithContext(ctx, "HEAD", "http://www.google.com/generate_204", nil)
	if err != nil {
		return 0, err
	}
	r, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	r.Body.Close()
	t, err := http.ParseTime(r.Header.Get("Date"))
	if err != nil {
		return 0, err
	}
	return time.Until(t), nil
}

// fixClock sets the goggles' clock when it is more than clockSlack off. Not knowing the time is no reason to
// stop: the clock may be right.
func fixClock(ctx context.Context, u *Underlay, set bool) {
	d := u.dialer()
	d.Resolver = u.resolver()
	d.Timeout = 3 * time.Second
	var off time.Duration
	err := errors.New("no server")
	for _, h := range []string{"time.cloudflare.com:123", "pool.ntp.org:123", "time.google.com:123"} {
		if off, err = sntpOffset(ctx, d, h); err == nil || ctx.Err() != nil {
			break
		}
	}
	if err != nil {
		off, err = httpOffset(ctx, u)
	}
	if err != nil {
		logf("cannot check the clock: %v", err)
		return
	}
	if off.Abs() < clockSlack {
		return
	}
	if !set {
		logf("the clock is off by %v and Set the clock is off: the VPN may fail", off.Round(time.Second))
		return
	}
	ts := unix.NsecToTimespec(time.Now().Add(off).UnixNano())
	if err := unix.ClockSettime(unix.CLOCK_REALTIME, &ts); err != nil {
		logf("the clock is off by %v and cannot be set: %v", off.Round(time.Second), err)
		return
	}
	logf("the clock was off by %v, set", off.Round(time.Second))
}
