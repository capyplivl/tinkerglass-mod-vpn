#!/bin/sh
# Builds the VPN itself (daemon/) for the goggles into assets/vpnd.gz. Needs Go; the same sources, Go version
# and flags give the same bytes. Parts of Tailscale the goggles have no use for are left out.
set -eu
cd "$(dirname "$0")/daemon"
omit="acme advertiseexitnode advertiseroutes androidbin appconnectors aws bird c2n captiveportal capture
 clientmetrics clientupdate cloud colorable completion completion_scripts conn25 dbus debug debugeventbus
 debugportmapper desktop_sessions doctor drive flashappliance hujsonconf identityfederation iptables kube
 linuxdnsfight logtail netlog networkmanager oauthkey portlist posture qrcodes relayserver resolved sdnotify
 serve ssh synology syslog syspolicy systray taildrop tap tpm tundevstats usermetrics wakeonlan webbrowser webclient"
tags=""
for t in $omit; do tags="$tags,ts_omit_$t"; done
out="${1:-}"            # a path: only the program, for this machine (the tests run it)
if [ -n "$out" ]; then arch=$(go env GOHOSTARCH); else arch=arm64; mkdir -p ../assets; fi
CGO_ENABLED=0 GOOS=linux GOARCH=$arch GOFLAGS=-mod=readonly go build -trimpath -buildvcs=false -tags "${tags#,}" -ldflags "-s -w -buildid=" -o "${out:-../assets/vpnd}" .
[ -z "$out" ] || exit 0
gzip -9nf ../assets/vpnd
ls -l ../assets/vpnd.gz
