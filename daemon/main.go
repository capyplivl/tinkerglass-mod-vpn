// SPDX-License-Identifier: AGPL-3.0-or-later

// vpnd is the VPN itself. The mod's program (src/vpn.c) unpacks and starts it, and stops it: tgd ends
// that program with the session, and vpnd goes with it.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"syscall"
	"time"

	_ "golang.org/x/crypto/x509roots/fallback"
)

type env struct {
	run, data, runRoot, config string
	owner, ownerStart          string // the program that holds the switch
}

func getEnv() (env, error) {
	e := env{os.Getenv("TG_RUN_DIR"), os.Getenv("TG_DATA_DIR"), os.Getenv("TG_RUN_ROOT"), os.Getenv("TG_CONFIG_FILE"),
		os.Getenv("TG_VPN_OWNER"), os.Getenv("TG_VPN_OWNER_START")}
	if e.run == "" || e.data == "" || e.runRoot == "" || e.config == "" {
		return e, errors.New("TG_RUN_DIR, TG_DATA_DIR, TG_RUN_ROOT and TG_CONFIG_FILE must be set")
	}
	return e, nil
}

// Status is what the goggles' page and the web panel show.
type Status struct {
	Tone     string   `json:"tone"`
	Value    string   `json:"value"`
	Detail   string   `json:"detail"`
	Mode     string   `json:"mode"`
	LoginURL string   `json:"login_url,omitempty"`
	Name     string   `json:"name,omitempty"`
	IPs      []string `json:"ips,omitempty"`
	Peers    int      `json:"peers"`
	Rx       uint64   `json:"-"`
	Tx       uint64   `json:"-"`
	Tun      bool     `json:"tun"`
	Pid      string   `json:"pid"`
	Start    string   `json:"start"`
}

type engine interface {
	Status(context.Context) Status
	Logout(context.Context)
	Close()
}

// setupError is one only the user can solve: it is not retried until something changes.
type setupError struct{ value, detail string }

func (e *setupError) Error() string    { return e.value + ": " + e.detail }
func fatal(value, detail string) error { return &setupError{value, detail} }

// ---- the log: two files of at most logMax ----

const logMax = 64 << 10

var logState struct {
	sync.Mutex
	path string
	n    int64
}

func logf(format string, a ...any) {
	line := time.Now().Format("2006-01-02 15:04:05 ") + strings.TrimSpace(fmt.Sprintf(format, a...)) + "\n"
	l := &logState
	l.Lock()
	defer l.Unlock()
	if l.path == "" {
		os.Stderr.WriteString(line)
		return
	}
	if l.n+int64(len(line)) > logMax {
		_ = os.Rename(l.path, l.path+".1")
		l.n = 0
	}
	f, err := os.OpenFile(l.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return
	}
	defer f.Close()
	n, _ := f.WriteString(line)
	l.n += int64(n)
}

// ---- status files ----

func publish(path string, b []byte, mode fs.FileMode) error {
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

func oneLine(s string, n int) string {
	s = strings.Join(strings.Fields(s), " ")
	for len(s) > n {
		r := []rune(s)
		s = string(r[:len(r)-1])
	}
	return s
}

type reporter struct {
	e    env
	last string
	said string
}

// report writes both files only when something changed: the run folder is on flash.
func (r *reporter) report(s Status) {
	s.Pid, s.Start = r.e.owner, r.e.ownerStart
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false) // src/account.c reads the link as it is
	_ = enc.Encode(s)
	js := buf.Bytes()
	if string(js) == r.last {
		return
	}
	r.last = string(js)
	short := map[string]string{"green": "On", "amber": "Wait", "red": "Error", "blue": "Log in"}[s.Tone]
	text := fmt.Sprintf("pid=%s\nstart=%s\ntone=%s\nvalue=%s\ndetail=%s\nshort=%s\n", s.Pid, s.Start, s.Tone,
		oneLine(s.Value, 90), oneLine(s.Detail, 90), short)
	if err := publish(filepath.Join(r.e.run, "status"), []byte(text), 0o644); err != nil {
		logf("status: %v", err)
	}
	// the login link lets whoever opens it add the goggles to a tailnet: root only
	if err := publish(filepath.Join(r.e.run, "vpn.json"), js, 0o600); err != nil {
		logf("vpn.json: %v", err)
	}
	if say := s.Value + ": " + s.Detail; say != r.said {
		r.said = say
		logf("%s", say)
	}
}

// ---- the loop ----

func stamp(paths ...string) string {
	s := ""
	for _, p := range paths {
		if fi, err := os.Stat(p); err == nil {
			s += fmt.Sprintf("%d.%d;", fi.ModTime().UnixNano(), fi.Size())
		} else {
			s += "-;"
		}
	}
	return s
}

const pollEvery = 2 * time.Second

func sleep(ctx context.Context, d time.Duration) bool {
	select {
	case <-ctx.Done():
		return false
	case <-time.After(d):
		return true
	}
}

func run(ctx context.Context, e env) {
	r := &reporter{e: e}
	wgConf := filepath.Join(e.data, wgConfFile)
	for ctx.Err() == nil {
		now := stamp(e.config, wgConf)
		cfg, err := loadConfig(e.config)
		if err != nil {
			r.report(Status{Tone: "red", Value: "Check the settings", Detail: err.Error()})
			sleep(ctx, pollEvery)
			continue
		}
		lk, err := readLink(e.runRoot)
		if err != nil {
			s := Status{Mode: cfg.Mode, Tone: "amber", Value: "Waiting for Wi-Fi", Detail: "Switch the Network mod on, in Join mode"}
			if err == errHotspot {
				s.Value, s.Detail = "Network is a hotspot", "Set the Network mod to Join and pick your phone's hotspot"
			}
			r.report(s)
			sleep(ctx, pollEvery)
			continue
		}
		wait, value, detail := session(ctx, e, cfg, lk, r, func() bool { return stamp(e.config, wgConf) != now })
		if value == "" || ctx.Err() != nil {
			continue
		}
		r.report(Status{Mode: cfg.Mode, Tone: "red", Value: value, Detail: detail})
		// until something changes, or it is time to try again
		for t := time.Duration(0); (wait == 0 || t < wait) && stamp(e.config, wgConf) == now; t += pollEvery {
			if l, err := readLink(e.runRoot); err != nil || l != lk || !sleep(ctx, pollEvery) {
				break
			}
		}
	}
}

// session runs one engine on one link until a setting, the link or the config changes. A value says why it
// failed; wait is when to try again (0: only after a change).
func session(ctx context.Context, e env, cfg Config, lk Link, r *reporter, changed func() bool) (wait time.Duration, value, detail string) {
	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	r.report(Status{Mode: cfg.Mode, Tone: "amber", Value: "Connecting", Detail: "Looking for the internet"})
	u, err := upUnderlay(ctx, lk)
	if err != nil {
		return 15 * time.Second, "No way out", err.Error()
	}
	defer u.close()
	fixClock(ctx, u, cfg.SetClock)
	if ctx.Err() != nil {
		return
	}
	start := startTS
	if cfg.Mode == "wireguard" {
		start = startWG
	}
	eng, err := start(ctx, e, cfg, u)
	if err != nil {
		var se *setupError
		if errors.As(err, &se) {
			return 0, se.value, se.detail
		}
		return 15 * time.Second, "Could not start", err.Error()
	}
	defer eng.Close()
	logout := filepath.Join(e.run, "logout")
	for {
		s := eng.Status(ctx)
		if ctx.Err() != nil {
			return
		}
		s.Mode = cfg.Mode
		r.report(s)
		if !sleep(ctx, pollEvery) || changed() {
			return
		}
		if l, err := readLink(e.runRoot); err != nil || l != lk {
			logf("the network changed")
			return
		}
		if os.Remove(logout) == nil {
			lctx, c := context.WithTimeout(ctx, 10*time.Second)
			eng.Logout(lctx)
			c()
			return
		}
	}
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "cleanup" { // after a run that was killed
		cleanupRoutes()
		return
	}
	if len(os.Args) > 1 && os.Args[1] == "doctor" {
		doctor(func(f string, a ...any) { fmt.Printf(f+"\n", a...) })
		return
	}
	e, err := getEnv()
	if err != nil {
		fmt.Fprintln(os.Stderr, "vpnd:", err)
		os.Exit(2)
	}
	logState.path = filepath.Join(e.run, "vpn.log")
	if fi, err := os.Stat(logState.path); err == nil {
		logState.n = fi.Size()
	}
	// the goggles have little memory to spare next to the video
	debug.SetGCPercent(50)
	debug.SetMemoryLimit(64 << 20)
	_ = syscall.Setpriority(syscall.PRIO_PROCESS, 0, 10)
	_ = os.Chmod(filepath.Join(e.data, wgConfFile), 0o600)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	logf("vpnd started")
	doctor(logf)
	run(ctx, e)
	cleanupRoutes()
	_ = os.Remove(filepath.Join(e.run, "status"))
	_ = os.Remove(filepath.Join(e.run, "vpn.json"))
	logf("vpnd stopped")
}

// doctor says what the kernel offers; also at the top of every log.
func doctor(say func(format string, a ...any)) {
	var un syscall.Utsname
	_ = syscall.Uname(&un)
	rel := ""
	for _, c := range un.Release {
		if c == 0 {
			break
		}
		rel += string(rune(c))
	}
	say("kernel: %v", rel)
	tun := "yes"
	if err := tunAvailable(); err != nil {
		tun = err.Error()
	}
	say("tun: %v", tun)
	rule := "yes"
	if err := ruleWorks(); err != nil {
		rule = err.Error()
	}
	say("routing rules: %v", rule)
	for _, n := range []string{"ip_tables_names", "if_inet6"} {
		_, err := os.Stat("/proc/net/" + n)
		say("%s: %v", n, err == nil)
	}
	say("clock: %v", time.Now().Format(time.RFC3339))
}
