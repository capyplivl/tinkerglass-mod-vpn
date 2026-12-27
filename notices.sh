#!/bin/sh
# Writes assets/THIRD-PARTY-NOTICES.txt: the licenses of everything built into the mod. Run after changing daemon/go.mod.
set -eu
cd "$(dirname "$0")"
mkdir -p assets
{
  echo "The VPN mod contains the following software."
  (cd daemon && GOOS=linux GOARCH=arm64 go list -deps -f '{{with .Module}}{{if not .Main}}{{.Path}} {{.Version}} {{.Dir}}{{end}}{{end}}' . | LC_ALL=C sort -u) | while read -r path version dir; do
    printf '\n======== %s %s\n\n' "$path" "$version"
    found=
    for f in "$dir"/LICENSE* "$dir"/COPYING* "$dir"/NOTICE* "$dir"/PATENTS*; do
      if [ -f "$f" ]; then cat "$f"; echo; found=1; fi
    done
    [ -n "$found" ] || { echo "no license file: $path" >&2; exit 1; }
  done
  printf '\n======== Go standard library and runtime\n\n'; cat "$(go env GOROOT)/LICENSE"
  printf '\n======== puff (zlib 1.3.1, contrib/puff)\n\n'; sed -n '/Copyright/,/\*\//p' src/third_party/puff.h
  printf '\n======== QR Code generator library 1.8.0 (C)\n\n'; sed -n '2,/\*\//p' src/third_party/qrcodegen.h
} > assets/THIRD-PARTY-NOTICES.txt.new
mv assets/THIRD-PARTY-NOTICES.txt.new assets/THIRD-PARTY-NOTICES.txt
