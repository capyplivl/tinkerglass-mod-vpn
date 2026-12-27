<script lang="ts">
  import type { PanelClient } from "#tg/panel";
  import { alive, loginLink, OFF, parseStatusFile, wireguardProblem, type VpnStatus } from "./status.ts";

  let { client }: { client: PanelClient } = $props();
  const RUN = `/data/tinkerglass/run/${client.manifest.id}`;

  let config = $state<Record<string, string>>({});
  let status = $state<VpnStatus>(OFF);
  let running = $state(false);
  let ready = $state(false);
  let busy = $state(false);
  let hasConf = $state(false);
  let conf = $state("");
  let error = $state("");
  let log = $state<string | null>(null);
  const link = $derived(loginLink(status.login_url));
  const confProblem = $derived(conf.trim() ? wireguardProblem(conf) : null);

  const message = (e: unknown) => (e instanceof Error ? e.message : String(e));
  async function read(path: string): Promise<string | null> {
    try { return new TextDecoder().decode(await client.readFile(path)); } catch { return null; }
  }

  async function poll() {
    const holder = await read(`${RUN}/vpn.state`);
    const h = holder === null ? null : parseStatusFile(holder);
    running = !!h?.pid && /^\d+$/.test(h.pid) && alive(h.start, await read(`/proc/${h.pid}/stat`));
    const json = running ? await read(`${RUN}/vpn.json`) : null;
    if (json) { try { status = JSON.parse(json); return; } catch { /* the status file then */ } }
    const text = await read(`${RUN}/status`);
    const s = text === null ? null : parseStatusFile(text);
    status = s && (running || !s.pid) ? s : OFF;
  }

  $effect(() => {
    (async () => {
      config = await client.getConfig();
      hasConf = (await client.readData("wg")) !== null;
      ready = true;
    })().catch((e) => { error = message(e); });
    let stop = false;
    (async () => { while (!stop) { await poll(); await new Promise((r) => setTimeout(r, 2000)); } })();
    return () => { stop = true; };
  });

  async function act(f: () => Promise<unknown>) {
    busy = true;
    error = "";
    try { await f(); } catch (e) { error = message(e); }
    busy = false;
  }
  const set = (key: string, value: string) => act(async () => { await client.setConfig({ [key]: value }); config = { ...config, [key]: value }; });
  const toggle = () => act(async () => { await client.launch(0, ["toggle"]); await new Promise((r) => setTimeout(r, 1500)); await poll(); });
  const saveConf = () => act(async () => {
    await client.writeData("wg", new TextEncoder().encode(conf.trim() + "\n"));
    conf = "";
    hasConf = true;
  });
  const removeConf = () => act(async () => { await client.removeData("wg"); hasConf = false; });
  async function pick(e: Event) {
    const f = (e.currentTarget as HTMLInputElement).files?.[0];
    if (f) conf = await f.text();
  }
  const showLog = () => act(async () => { log = (await read(`${RUN}/vpn.log`)) ?? "No log yet"; });
</script>

{#snippet check(key: string, label: string, help: string)}
  <label class="row"><span>{label}<small>{help}</small></span>
    <input type="checkbox" checked={config[key] === "1"} disabled={busy} onchange={(e) => set(key, e.currentTarget.checked ? "1" : "0")} /></label>
{/snippet}
{#snippet text(key: string, label: string, help: string, secret = false)}
  <label class="row"><span>{label}<small>{help}</small></span>
    <input type={secret ? "password" : "text"} autocomplete="off" maxlength="95" value={config[key] ?? ""} disabled={busy}
      onchange={(e) => set(key, e.currentTarget.value.trim())} /></label>
{/snippet}

<section class="state {status.tone}">
  <div><strong>{status.value}</strong><p>{status.detail}</p>
    {#if status.name}<p>{status.name}</p>{/if}
    {#if status.ips?.length}<p>{status.ips.join(", ")}</p>{/if}
    {#if running && status.tun === false && status.ips?.length}<p>No TUN in the kernel: programs on the goggles use SOCKS5 127.0.0.1:1055</p>{/if}
  </div>
  <button onclick={toggle} disabled={busy || !ready}>{running ? "Switch off" : "Switch on"}</button>
</section>
{#if link}<label class="login">Log in to Tailscale: open this address in any browser
  <input readonly value={link} onfocus={(e) => e.currentTarget.select()} /></label>{/if}
{#if error}<p class="error" role="alert">{error}</p>{/if}

{#if ready}
  <label class="row"><span>VPN type</span>
    <select value={config.mode} disabled={busy} onchange={(e) => set("mode", e.currentTarget.value)}>
      <option value="tailscale">Tailscale</option><option value="wireguard">WireGuard</option>
    </select></label>
  {#if config.mode === "wireguard"}
    <h3>WireGuard config</h3>
    <p>{hasConf ? "A config is on the goggles. Paste another one to replace it." : "Paste the .conf file from your server or VPN provider, or choose it."}</p>
    <textarea rows="10" spellcheck="false" placeholder="[Interface]&#10;PrivateKey = …&#10;Address = 10.0.0.2/24&#10;&#10;[Peer]&#10;…" bind:value={conf}></textarea>
    {#if confProblem}<p class="error">{confProblem}</p>{/if}
    <div class="buttons"><input type="file" accept=".conf,text/plain" onchange={pick} />
      <button onclick={saveConf} disabled={busy || !conf.trim() || !!confProblem}>Save to goggles</button>
      {#if hasConf}<button onclick={removeConf} disabled={busy}>Remove</button>{/if}</div>
  {:else}
    {@render text("hostname", "Name in the tailnet", "")}
    {@render check("accept_routes", "Use subnet routes", "Reach networks other devices share, such as your home network.")}
    {@render text("exit_node", "Exit node", "Name or address; empty: none.")}
    {@render text("authkey", "Auth key", "Optional: logs in without the link.", true)}
    {@render text("control_url", "Control server", "Your own, such as Headscale. Empty: Tailscale.")}
  {/if}
  {@render check("inbound", "Let VPN devices in", "They reach what the goggles offer on Wi-Fi, such as Screen Cast.")}
  {@render check("set_clock", "Set the clock", "Corrects a clock more than two minutes off: a VPN does not connect with a wrong one.")}
  <div class="buttons"><button onclick={showLog} disabled={busy}>Show log</button></div>
  {#if log !== null}<pre>{log}</pre>{/if}
{/if}

<style>
  .state { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: .75rem 1rem; border-left: 4px solid #6b7b7e; margin-bottom: 1rem; }
  .state p { margin: .2rem 0 0; overflow-wrap: anywhere; }
  .green { border-color: #3ec46d; } .amber { border-color: #ffb020; } .red { border-color: #e5484d; } .blue { border-color: #3b8cf6; }
  .row { display: flex; justify-content: space-between; align-items: center; gap: 1rem; padding: .5rem 0; }
  .row small { display: block; opacity: .7; }
  .row input:not([type="checkbox"]), .row select { width: min(16rem, 50%); }
  .login { display: block; margin-bottom: .5rem; }
  .login input { display: block; width: 100%; box-sizing: border-box; margin-top: .3rem; }
  .buttons { display: flex; flex-wrap: wrap; gap: .5rem; margin: .5rem 0; }
  .error { color: #e5484d; }
  textarea { width: 100%; box-sizing: border-box; font-family: monospace; }
  pre { max-height: 20rem; overflow: auto; font-size: .8rem; white-space: pre-wrap; overflow-wrap: anywhere; }
</style>
