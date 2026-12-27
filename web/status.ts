// SPDX-License-Identifier: AGPL-3.0-or-later
/** What the panel shows: run/vpn/vpn.json (daemon/main.go Status), else the switch's own status file. */
export interface VpnStatus {
  tone: string;
  value: string;
  detail: string;
  mode?: string;
  login_url?: string;
  name?: string;
  ips?: string[];
  tun?: boolean;
}

export const OFF: VpnStatus = { tone: "grey", value: "Off", detail: "Switch VPN on" };

/** The writer named in a file still runs: its /proc/<pid>/stat has the same start time. */
export function alive(start: string, stat: string | null): boolean {
  if (stat === null) return false;
  const f = stat.slice(stat.lastIndexOf(")") + 2).split(" ");
  return f[0] !== "Z" && f[19] === start;
}

export function parseStatusFile(text: string): VpnStatus & { pid: string; start: string } {
  const get = (k: string) => text.split("\n").find((l) => l.startsWith(`${k}=`))?.slice(k.length + 1) ?? "";
  return { tone: get("tone") || "grey", value: get("value"), detail: get("detail"), pid: get("pid"), start: get("start") };
}

/** Only a web address becomes a link. */
export function loginLink(url: string | undefined): string | null {
  try { const u = new URL(url ?? ""); return u.protocol === "https:" || u.protocol === "http:" ? u.href : null; }
  catch { return null; }
}

/** A quick look at a WireGuard file before it is sent; the goggles check it for real. */
export function wireguardProblem(text: string): string | null {
  if (!/^\s*\[Interface\]/im.test(text)) return "There is no [Interface] section";
  if (!/^\s*PrivateKey\s*=\s*[A-Za-z0-9+/]{42,43}=\s*([#;].*)?$/im.test(text)) return "PrivateKey is missing or not a key";
  if (!/^\s*Address\s*=\s*\S/im.test(text)) return "Address is missing";
  if (!/^\s*\[Peer\]/im.test(text)) return "There is no [Peer] section";
  if (!/^\s*PublicKey\s*=\s*[A-Za-z0-9+/]{42,43}=\s*([#;].*)?$/im.test(text)) return "PublicKey is missing or not a key";
  return null;
}
