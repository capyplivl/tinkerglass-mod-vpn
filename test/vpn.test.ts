// Host tests: the switch (src/vpn.c) with a stand-in for vpnd and the Network mod, the account screen and the
// panel's helpers. The VPN itself is tested in daemon/ (go test, as root). Run from a tinkerglass checkout:
//   TINKERGLASS=$PWD pnpm exec tsx --test ../tinkerglass-mod-vpn/test/vpn.test.ts
import assert from "node:assert/strict";
import { execFileSync, spawn, spawnSync, type ChildProcess } from "node:child_process";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { after, before, test } from "node:test";
import { fileURLToPath } from "node:url";
import { gzipSync } from "node:zlib";
import { alive, loginLink, parseStatusFile, wireguardProblem } from "../web/status.ts";

const MOD = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const TG = resolve(process.env.TINKERGLASS ?? join(MOD, "../tinkerglass"));
const TMP = mkdtempSync(join(tmpdir(), "vpn-"));
const FLAGS = ["-DTG_HOST", "-g", "-O1", "-fsanitize=address,undefined", "-fno-sanitize-recover=undefined", "-Wall", "-Wextra", "-Werror",
  "-Wno-unused-parameter", "-Wno-format-truncation", "-std=gnu11", "-I", join(TG, "device/sdk"), "-I", join(TG, "device/runtime/common"), "-I", join(TG, "device/lib/ui")];
const src = (f: string) => join(MOD, "src", f);
const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));

before(() => {
  execFileSync("cc", [...FLAGS, "-o", join(TMP, "vpn"), src("vpn.c"), src("third_party/puff.c")], { stdio: "inherit" });
  execFileSync("cc", [...FLAGS, "-o", join(TMP, "account"), src("account.c"), src("third_party/qrcodegen.c"), join(TG, "device/lib/ui/ui.c"),
    join(TG, "device/lib/ui/draw.c"), join(TG, "device/runtime/common/tgc.c"), "-lm", "-lpthread"], { stdio: "inherit" });
});
after(() => rmSync(TMP, { recursive: true, force: true }));

// says what it was called with; ends well on SIGTERM
const GOOD = `#!/bin/sh
echo "$1 $TG_VPN_OWNER" >> "$TG_RUN_DIR/calls"
[ "$1" = cleanup ] && exit 0
trap 'echo term >> "$TG_RUN_DIR/calls"; exit 0' TERM
while :; do sleep 0.05; done
`;

class Goggles {
  dir = mkdtempSync(join(TMP, "g-"));
  cur = join(this.dir, "current");
  run = join(this.dir, "run/vpn");
  data = join(this.dir, "data/vpn");
  env = { ...process.env, TG_RUN_ROOT: join(this.dir, "run"), TG_RUN_DIR: this.run, TG_DATA_DIR: this.data, TG_CURRENT_DIR: this.cur, TG_CONFIG_FILE: join(this.dir, "config/vpn.conf") };
  bin = join(this.cur, "mods/vpn/bin/vpn");
  constructor(vpnd = GOOD) {
    for (const d of [this.run, this.data, join(this.dir, "run/network"), join(this.dir, "data/tinkerglass/run/display"), join(this.dir, "data/tinkerglass/log"), join(this.cur, "mods/vpn/bin"), join(this.cur, "mods/vpn/assets"), join(this.cur, "mods/network/bin")]) mkdirSync(d, { recursive: true });
    copyFileSync(join(TMP, "vpn"), this.bin);
    this.ship(vpnd);
    const net = join(this.cur, "mods/network/bin/network");
    writeFileSync(net, `#!/bin/sh\necho "$* $TG_RUN_DIR $TG_CONFIG_FILE" >> "${this.run}/net"\n[ "$1" = up ] && printf 'state=up\\npid=4242\\nstart=77\\nchanged=1\\n'\nexit 0\n`);
    chmodSync(net, 0o755);
  }
  ship(vpnd: string) { writeFileSync(join(this.cur, "mods/vpn/assets/vpnd.gz"), gzipSync(vpnd)); }
  start(cmd = "toggle"): ChildProcess { return spawn(this.bin, [cmd], { env: this.env, stdio: "ignore" }); }
  call(cmd: string) { return spawnSync(this.bin, [cmd], { env: this.env, encoding: "utf8" }); }
  read(f: string) { try { return readFileSync(join(this.run, f), "utf8"); } catch { return ""; } }
  async until(what: string, ok: () => boolean) {
    for (let i = 0; i < 200; i++) { if (ok()) return; await sleep(50); }
    assert.fail(`${what}: calls=${this.read("calls")} status=${this.read("status")}`);
  }
}
const ended = (p: ChildProcess) => new Promise<number | null>((r) => { if (p.exitCode !== null) r(p.exitCode); else p.on("exit", (c) => r(c)); });

test("on: unpacks vpnd, brings the link up; off: ends both and leaves nothing", async () => {
  const g = new Goggles(), p = g.start();
  await g.until("vpnd runs", () => g.read("calls").includes(` ${p.pid}\n`));
  await g.until("the link's answer", () => g.read("network.out").includes("changed=1"));
  assert.match(g.read("vpn.state"), new RegExp(`^pid=${p.pid}\nstart=\\d+\n$`));
  await sleep(1200);
  assert.equal(g.call("up").status, 0);
  assert.equal(g.call("toggle").status, 0);
  assert.equal(await ended(p), 0);
  assert.equal(g.read("calls"), ` ${p.pid}\nterm\ncleanup ${p.pid}\n`);
  const net = `${join(g.dir, "run/network")} ${join(g.dir, "config/network.conf")}\n`;
  assert.equal(g.read("net"), `up join ${net}down --holder=4242:77 ${net}`);
  for (const f of ["vpn.state", "status", "vpn.json", "network.out"]) assert.equal(existsSync(join(g.run, f)), false, f);
});

test("a link that is already up is left alone; a new version replaces the unpacked one", async () => {
  const g = new Goggles();
  const start = readFileSync("/proc/self/stat", "utf8").split(") ")[1].split(" ")[19];
  writeFileSync(join(g.dir, "run/network/network.state"), `state=up\npid=${process.pid}\nstart=${start}\n`);
  for (const v of [GOOD, GOOD + "# 2\n"]) {
    g.ship(v);
    const p = g.start("up");
    await g.until("vpnd runs", () => g.read("calls").includes(` ${p.pid}\n`));
    p.kill("SIGTERM");
    assert.equal(await ended(p), 0);
    const files = readdirSync(g.data);
    assert.equal(files.length, 1);
    assert.equal(readFileSync(join(g.data, files[0]), "utf8"), v);
  }
  assert.equal(g.read("net"), "");
});

test("vpnd that keeps failing: tried again, cleaned up after, then a reason stays", async () => {
  const g = new Goggles(`#!/bin/sh\necho "run $1" >> "$TG_RUN_DIR/calls"\n[ "$1" = cleanup ] || exit 3\n`), p = g.start();
  await g.until("it gives up", () => p.exitCode !== null).catch(async () => { await ended(p); });
  assert.equal(p.exitCode, 1);
  assert.equal(g.read("calls"), "run \nrun cleanup\n".repeat(4));
  assert.match(g.read("status"), /^tone=red\nvalue=Could not start\n/);
  assert.equal(g.call("down").status, 0);
});

test("a damaged file is refused and never run", () => {
  const g = new Goggles(), gz = join(g.cur, "mods/vpn/assets/vpnd.gz"), b = readFileSync(gz);
  for (const at of [12, 40, b.length - 6, b.length - 2]) {
    const c = Buffer.from(b);
    c[at] ^= 0x55;
    writeFileSync(gz, c);
    assert.equal(g.call("up").status, 1, `byte ${at}`);
  }
  for (const n of [0, 5, 31, 60]) { writeFileSync(gz, b.subarray(0, n)); assert.equal(g.call("up").status, 1, `${n} bytes`); }
  assert.match(g.read("status"), /Cannot unpack/);
  assert.equal(g.read("calls"), "");
  assert.deepEqual(readdirSync(g.data), []);
});

test("vpnd ends when the switch is killed", async () => {
  const g = new Goggles(), p = g.start();
  await g.until("vpnd runs", () => g.read("calls").includes(` ${p.pid}\n`));
  p.kill("SIGKILL");
  await g.until("vpnd ends", () => g.read("calls").includes("term"));
});

test("the vpnd that ships unpacks", { skip: !existsSync(join(MOD, "assets/vpnd.gz")) }, () => {
  const g = new Goggles();
  copyFileSync(join(MOD, "assets/vpnd.gz"), join(g.cur, "mods/vpn/assets/vpnd.gz"));
  g.call("doctor");           // does not run on this machine, but is written only when its checksum fits
  const files = readdirSync(g.data);
  assert.equal(files.length, 1);
  assert.equal(readFileSync(join(g.data, files[0])).subarray(0, 4).toString("latin1"), "\x7fELF");
});

function account(g: Goggles, keys: string, dump?: string) {
  const p = spawnSync(join(TMP, "account"), [], { encoding: "utf8", env: { ...g.env, TG_ROOT: g.dir, TG_RUN_ROOT: join(g.dir, "run"), TG_UI_KEYS: keys, TG_UI_FONTS: join(TG, "device/lib/ui/font"), ...(dump ? { TG_UI_DUMP: dump } : {}) } });
  assert.equal(p.status, 0, p.stdout + p.stderr);
}

test("the account screen shows the code, and logs out only when told twice", () => {
  const g = new Goggles(), dump = process.env.VPN_DUMP;
  const start = readFileSync("/proc/self/stat", "utf8").split(") ")[1].split(" ")[19];
  account(g, "BACK", dump && `${dump}/off-%02d.ppm`);
  writeFileSync(join(g.run, "vpn.state"), `pid=${process.pid}\nstart=${start}\n`);
  writeFileSync(join(g.run, "vpn.json"), `{"tone":"blue","value":"Log in","detail":"x","mode":"tailscale","login_url":"https://login.tailscale.com/a/1b2c3d4e5f6071"}\n`);
  account(g, "OK,BACK", dump && `${dump}/code-%02d.ppm`);
  assert.equal(existsSync(join(g.run, "logout")), false);
  writeFileSync(join(g.run, "vpn.json"), `{"tone":"green","value":"Connected","detail":"100.64.0.1","mode":"tailscale","name":"goggles.tail1234.ts.net"}\n`);
  account(g, "OK,BACK,BACK", dump && `${dump}/on-%02d.ppm`);
  assert.equal(existsSync(join(g.run, "logout")), false);
  account(g, "OK,LEFT,OK,BACK");
  assert.equal(existsSync(join(g.run, "logout")), true);
});

test("the daemon's defaults are mod.json's", () => {
  const cfg = JSON.parse(readFileSync(join(MOD, "mod.json"), "utf8")).config as Record<string, { default: unknown }>;
  const go = readFileSync(join(MOD, "daemon/config.go"), "utf8");
  const line = go.match(/return Config\{(.*)\}/)![1];
  const has = Object.fromEntries(line.split(", ").map((x) => x.split(": ")));
  const name: Record<string, string> = { mode: "Mode", inbound: "Inbound", hostname: "Hostname", authkey: "AuthKey", control_url: "ControlURL", exit_node: "ExitNode", accept_routes: "AcceptRoutes", set_clock: "SetClock" };
  assert.deepEqual(Object.keys(cfg).sort(), Object.keys(name).sort());
  for (const [k, f] of Object.entries(cfg)) {
    assert.match(go, new RegExp(`case "${k}"`));
    assert.equal(has[name[k]] ?? (typeof f.default === "boolean" ? "false" : '""'), JSON.stringify(f.default), k);
  }
});

test("the panel's helpers", () => {
  const key = "yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=";
  const conf = `[Interface]\nPrivateKey = ${key}\nAddress = 10.0.0.2/24\n[Peer]\nPublicKey = ${key} # home\n`;
  assert.equal(wireguardProblem(conf), null);
  assert.match(wireguardProblem(conf.replace("Address", "Adress"))!, /Address/);
  assert.match(wireguardProblem("hello")!, /Interface/);
  assert.equal(loginLink("javascript:alert(1)"), null);
  assert.equal(loginLink("https://login.tailscale.com/a/1"), "https://login.tailscale.com/a/1");
  assert.equal(loginLink(undefined), null);
  const stat = readFileSync("/proc/self/stat", "utf8"), start = stat.slice(stat.lastIndexOf(")") + 2).split(" ")[19];
  assert.equal(alive(start, stat), true);
  assert.equal(alive("1", stat), false);
  assert.equal(parseStatusFile("pid=1\nstart=2\ntone=red\nvalue=a=b\ndetail=c\n").value, "a=b");
});
