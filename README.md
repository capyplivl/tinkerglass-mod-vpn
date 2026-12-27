# VPN

A [tinkerglass](https://tinkerglass.org) mod that puts DJI Goggles 3 into your VPN: **Tailscale** (or your own Headscale) or any **WireGuard** server with a standard config file.
Example: the goggles are on your phone's hotspot in the field, and your computer at home opens their Screen Cast.

> Tested on a computer with simulated networks, **not yet on goggles**.

## Setting it up

First set up the [Network](https://tinkerglass.org) mod so that the goggles can join a Wi-Fi network, such as your phone's hotspot. VPN switches it on by itself when needed.

**Tailscale**

1. Switch **VPN** on in the tinkerglass menu.
2. Open **Log in to Tailscale** and scan the code with your phone, or copy the address from the mod's panel in the web app into a browser.
3. The goggles are in your tailnet as `goggles`. The login stays until you log out.

**WireGuard**

1. In the mod's panel, choose *WireGuard*, paste or choose the `.conf` file and save it.
2. Switch **VPN** on.

## What works through it

| | |
| --- | --- |
| VPN device → goggles | Services the goggles offer on Wi-Fi, such as Screen Cast, at the goggles' VPN address and the same port. Services only for the goggles themselves (loopback) are not reachable. Turn *Let VPN devices in* off to close this. |
| Goggles → VPN, kernel with TUN | Every program, through the interface `tgvpn0`. |
| Goggles → VPN, kernel without TUN | Only programs that can use the SOCKS5 proxy at `127.0.0.1:1055`. |

Whether the Goggles 3 kernel has TUN is not known yet. The log and the panel say which of the two is in use.

- **Whole internet through the VPN**: an *Exit node* for Tailscale, `AllowedIPs = 0.0.0.0/0` for WireGuard.
- **Home network behind another tailnet device**: turn *Use subnet routes* on.
- `DNS` in a WireGuard file is used by the proxy. `PreUp`, `PostUp`, `PreDown`, `PostDown`, `Table` and `SaveConfig` are ignored: a config file runs no commands.
- Reaching the goggles needs a service to reach: the mod adds none of its own.

## Good to know

- Anyone in your VPN who may reach the goggles can use what they offer. Limit it with Tailscale's access rules or your server's firewall.
- The WireGuard key and the Tailscale login are stored on the goggles. If you lose the goggles, remove the device in Tailscale's admin console or the peer on your server.
- A VPN needs the right time. The mod sets the goggles' clock when it is more than two minutes off; *Set the clock* turns that off.
- Logging out while the VPN is off only forgets the login on the goggles. Remove the device in the admin console too.

## If something does not work

Press *Show log* in the panel. The log begins with what the kernel offers (`tun:`, `routing rules:`) and contains no keys, but it does contain addresses and device names. Attach it to an [issue](https://github.com/capyplivl/tinkerglass-mod-vpn/issues).

## Development

`daemon/` is the VPN itself, in Go: Tailscale's `tsnet` and `wireguard-go`. `src/vpn.c` is the switch that unpacks, runs and ends it, `src/account.c` the login screen, `web/` the panel.

```sh
./build-daemon.sh                          # assets/vpnd.gz, needed before the mod is built
./notices.sh                               # after changing daemon/go.mod
cd daemon && sudo go test .                # real tunnels between network namespaces
```

With a [tinkerglass](https://github.com/tinkerglass-org/tinkerglass) checkout next to this one, from that checkout:

```sh
pnpm exec tsx --test ../tinkerglass-mod-vpn/test/vpn.test.ts
pnpm tg dev check --dir=../tinkerglass-mod-vpn --target=g3
pnpm tg dev panel --dir=../tinkerglass-mod-vpn
pnpm tg dev pack --dir=../tinkerglass-mod-vpn --panel=out/panels/vpn
```

## License

AGPL-3.0-or-later. Licenses of the software built in: `assets/THIRD-PARTY-NOTICES.txt`.

WireGuard is a registered trademark of Jason A. Donenfeld. This mod is not made or endorsed by WireGuard or Tailscale.
