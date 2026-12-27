import assert from "node:assert/strict";
import { ChildProcess } from "node:child_process";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import test from "node:test";
import { Client, InMemoryTransport } from "@modelcontextprotocol/client";
import { StdioClientTransport } from "@modelcontextprotocol/client/stdio";
import { RESOURCE_MIME_TYPE } from "@modelcontextprotocol/ext-apps/server";
import { action, Failure, resolveSemanticHotkey, VALID_KEYS } from "../dist/common.js";
import { browserHost, browserNextStep } from "../dist/browser-host.js";
import { createServer } from "../dist/server.js";
import { Sessions } from "../dist/sessions.js";
import { DeviceStore, deviceSchema, devicePermissions, permissions } from "../dist/store.js";

const names = (prefix, words) => words.trim().split(/\s+/).map((name) => prefix + name);
const original = names("crossdesk_", `
  open open_browser list_devices connect get_session desktop desktop_action wait_ui audio audio_capture
  list_sessions set_recovery capture_displays drag_across video_settings screenshot action unlock wait
  set_control clipboard_get files_list files_transfer files_status files_cancel system_status release_inputs
  system_command clipboard_set select_display disconnect`);
const domains = names("crossdesk_", "exec exec_status fs tunnel vpn_health browser");
const compact = names("remote_", "connect disconnect status capture act exec fs tunnel browser handoff");
const identity = { name: "test", version: "1" };
const legacy = { alias: "old", server: "example.test", port: 9099, device_id: "123456789", authorization: "control" };

async function storeFor(t, devices = []) {
  const root = await mkdtemp(fileURLToPath(new URL("../dist/test-", import.meta.url)));
  t.after(() => rm(root, { recursive: true, force: true }));
  const store = new DeviceStore(root);
  await store.initialize();
  await writeFile(store.file, JSON.stringify({ version: 1, devices }));
  return store;
}

async function setup(t, mode, { apps = false, sessions, browser = {} } = {}) {
  sessions ??= new Sessions(await storeFor(t), apps ? "apps" : "off");
  const server = createServer(sessions, browser, {}, mode);
  const [c, s] = InMemoryTransport.createLinkedPair();
  const capabilities = apps ? { extensions: { "io.modelcontextprotocol/ui": { mimeTypes: [RESOURCE_MIME_TYPE] } } } : {};
  const client = new Client(identity, { capabilities });
  t.after(async () => { await client.close(); await server.close(); });
  await server.connect(s);
  await client.connect(c);
  return {
    list: async () => (await client.listTools()).tools,
    call: (name, args = {}) => client.callTool({ name, arguments: args }),
  };
}

function budget(t, label, tools, expected, maximum) {
  assert.deepEqual(tools.map((d) => d.name).sort(), [...expected].sort());
  const size = JSON.stringify(tools, null, 2).length;
  t.diagnostic(`${label} (${tools.length} tools): ${size} chars < ${maximum}`);
  assert.ok(size < maximum, `${label}: ${size}`);
}

test("default full retains every original tool and adds six domains", async (t) => {
  const { list, call } = await setup(t);
  const tools = await list();
  budget(t, "original", tools.filter((d) => original.includes(d.name)), original, 25000);
  budget(t, "full", tools, [...original, ...domains], 25000);
  assert.equal((await call("remote_connect")).structuredContent.error.code, "UNKNOWN_TOOL");
});

test("compact lists and accepts only its ten model tools", async (t) => {
  const { list, call } = await setup(t, "compact");
  const tools = await list();
  budget(t, "compact", tools, compact, 15000);
  const act = tools.find((d) => d.name === "remote_act");
  assert.equal(act.annotations.destructiveHint, true);
  assert.deepEqual(act.inputSchema.properties.condition.enum, ["changed", "stable", "present", "absent"]);
  for (const name of ["crossdesk_open", "crossdesk_ui_ready", "crossdesk_exec"]) {
    assert.equal((await call(name)).structuredContent.error.code, "UNKNOWN_TOOL");
  }
  const opened = await call("remote_connect");
  assert.match(opened.structuredContent.next_step, /remote_connect/);
  const { view_id } = opened.structuredContent;
  const status = await call("remote_status", { operation: "get_session", view_id, wait_ms: 0 });
  assert.equal(status.structuredContent.view_id, view_id);
  assert.equal((await call("remote_status", { operation: "list_sessions", view_id })).structuredContent.error.code, "INVALID_ARGUMENT");
  assert.equal((await call("remote_connect", { password: "forbidden" })).structuredContent.error.code, "INVALID_ARGUMENT");
});

test("app-only tools require UI capability, policy and view authentication in both modes", async (t) => {
  for (const mode of ["full", "compact"]) {
    const { list, call } = await setup(t, mode, { apps: true });
    const tools = await list();
    const ui = tools.filter((d) => d._meta?.ui.visibility.join() === "app");
    assert.equal(ui.length, 11);
    assert.equal(tools.length, (mode === "full" ? 37 : 10) + 11);
    const model = tools.filter((d) => !ui.includes(d));
    budget(t, mode + " with UI metadata", model, mode === "full" ? [...original, ...domains] : compact,
      mode === "full" ? 25000 : 15000);
    const opened = await call(mode === "full" ? "crossdesk_open" : "remote_connect");
    const auth = opened._meta["crossdesk/ui"];
    assert.ok(!JSON.stringify(opened.content).includes(auth.ui_token));
    const wrong = await call("crossdesk_ui_ready", { ...auth, ui_token: "wrong" });
    assert.equal(wrong.structuredContent.error.code, "VIEW_UNAUTHORIZED");
    assert.equal((await call("crossdesk_ui_ready", auth)).structuredContent.panel_status, "ready");
  }
});

test("stdio CLI uses full by default, env fallback, then explicit flag", async (t) => {
  const store = await storeFor(t);
  for (const [env, flags, count] of [
    [{}, [], 37], [{ CROSSDESK_MCP_TOOLSET: "compact" }, [], 10],
    [{ CROSSDESK_MCP_TOOLSET: "compact" }, ["--toolset=full"], 37], [{}, ["--toolset=compact", "--route-policy=lan-first", "--lan-hint=host.test:52888"], 10],
  ]) {
    const client = new Client(identity);
    const cli = new StdioClientTransport({
      command: process.execPath,
      args: [fileURLToPath(new URL("../dist/main.js", import.meta.url)), "serve", "--stdio",
        "--config-dir", store.directory, "--panel=off", ...flags],
      env,
    });
    try {
      await client.connect(cli);
      const tools = (await client.listTools()).tools;
      assert.equal(tools.length, count);
      assert.ok(JSON.stringify(tools, null, 2).length < (count === 10 ? 15000 : 25000));
    } finally { await client.close(); }
  }
});

test("key validation retains all 118 keys and strict action and sequence rules", () => {
  assert.equal(VALID_KEYS.size, 118);
  for (const key of VALID_KEYS) {
    for (const type of ["key_press", "key_down", "key_up"]) action.parse({ type, key });
  }
  for (const invalid of [
    { type: "key_press", key: "not_a_key" }, { type: "key_down", key: "F25" },
    { type: "hotkey", keys: ["META", "META"] }, { type: "semantic_hotkey", action: "unknown" },
    { type: "sequence", actions: [{ type: "key_down", key: "A" }] },
    { type: "sequence", actions: [{ type: "type_text", text: "a".repeat(9000) }, { type: "type_text", text: "b".repeat(9000) }] },
  ]) assert.equal(action.safeParse(invalid).success, false);
});

test("semantic shortcuts use the remote platform for single actions and sequences", async (t) => {
  for (const platform of ["macos", "darwin", "windows", "linux"]) {
    const modifier = ["macos", "darwin"].includes(platform) ? "META" : "CTRL";
    assert.deepEqual(resolveSemanticHotkey("copy", platform), [modifier, "C"]);
    assert.deepEqual(resolveSemanticHotkey("paste", platform), [modifier, "V"]);
  }
  const { sessions, calls } = await fakeSession(t, { desktop_control: true });
  const { call } = await setup(t, "compact", { sessions });
  const send = (action) => call("remote_act", { operation: "action", action, session_id: "s",
    observation_id: "s_frame", operation_id: "op", observe_after: false });
  const save = { type: "semantic_hotkey", action: "save" };
  assert.equal((await send({ type: "key_press", key: "BAD" })).structuredContent.error.code, "INVALID_ARGUMENT");
  await send(save);
  await send({ type: "sequence", actions: [save] });
  assert.deepEqual(calls[0].args.action, { type: "hotkey", keys: ["META", "S"] });
  assert.deepEqual(calls[1].args.action.actions, [calls[0].args.action]);
  assert.equal(calls[1].args.action.interval_ms, 100);
});

test("legacy device profiles, explicit grants, filters and credential-only updates", async (t) => {
  const device = { ...legacy, alias: "new", device_id: "987654321", tags: ["office", "lab"],
    permissions: { workspace_diag: true }, route_policy: "lan-first", lan_hint: "host.test",
    virtual_hosts: { test: "test.local" }, tunnel_allowlist: ["test:443"], vpn_profile: { probe_port: 443 } };
  const store = await storeFor(t, [legacy, device]);
  const [old, current] = await store.list();
  assert.deepEqual(old.permissions, {
    observe: true, desktop_control: true, workspace_diag: false, workspace_exec: false,
    network_tunnel: false, browser_bridge: false,
  });
  assert.deepEqual(old.tags, []);
  assert.equal(devicePermissions({ ...legacy, authorization: "observe" }).desktop_control, false);
  assert.equal(current.permissions.desktop_control, false);
  assert.deepEqual(await store.list({ permissions: ["workspace_exec"] }), []);
  const { call } = await setup(t, "compact", { sessions: new Sessions(store, "off") });
  const filtered = await call("remote_status", { operation: "list_devices", tags: ["office", "lab"], permissions: ["workspace_diag"] });
  assert.deepEqual(filtered.structuredContent.devices, [current]);
  assert.deepEqual(await store.list({ tags: ["office", "unknown"] }), []);
  await store.save({ ...legacy, alias: device.alias, device_id: device.device_id });
  assert.deepEqual(await store.device(device.alias), deviceSchema.parse(device));
  for (const invalid of [{ tags: [""] }, { tags: Array(17).fill("a") }, { lan_hint: "" },
    { route_policy: "unknown" }, { permissions: { admin: true } }, { vpn_profile: { probe_port: 65536 } }])
    assert.equal(deviceSchema.safeParse({ ...legacy, ...invalid }).success, false);
});

test("a second instance cannot acquire a device lock until release", async (t) => {
  const store = await storeFor(t);
  const other = new DeviceStore(store.directory);
  const sessions = new Sessions(other, "off");
  other.device = async () => ({ ...legacy, alias: "another", server: "EXAMPLE.TEST" });
  other.password = async () => "";
  const key = "device:example.test:9099:123456789";
  const release = await store.lock(key);
  await assert.rejects(other.lock(key), { code: "DEVICE_BUSY" });
  await assert.rejects(sessions.connectSaved("another", "observe", 0), { code: "DEVICE_BUSY" });
  await release();
  await (await other.lock(key))();
});

// Exercise real session guards and serialization without launching a native process.
async function fakeSession(t, grants) {
  const sessions = new Sessions(await storeFor(t), "off");
  const calls = [];
  const device = deviceSchema.parse({ ...legacy, permissions: grants });
  const s = {
    id: "s", device, permissions: devicePermissions(device), status: { state: "ready", platform: "macos" },
    native: {
      connection: {},
      sequenceSupported: true,
      async request(method, args) { calls.push({ method, args }); return { status: "submitted" }; },
    },
  };
  sessions.active.set(s.id, s);
  return { sessions, calls, s };
}

test("legacy control never grants access to new domains, and denials precede native requests", async (t) => {
  const { sessions, calls } = await fakeSession(t, undefined);
  const { call } = await setup(t, "full", { sessions });
  for (const [name, args, scope] of [
    ["exec", { operation_id: "job", command: "example" }, "workspace_exec"],
    ["exec_status", { operation_id: "job" }, "workspace_exec"],
    ["fs", { operation: "list" }, "workspace_diag"],
    ["fs", { operation: "patch", path: "test", target: "before", replacement: "edit", operation_id: "patch" }, "workspace_exec"],
    ["tunnel", { operation: "list" }, "network_tunnel"],
    ["vpn_health", {}, "network_tunnel"],
    ["browser", { operation: "tabs" }, "browser_bridge"],
  ]) {
    const result = await call("crossdesk_" + name, { session_id: "s", ...args });
    assert.equal(result.structuredContent.error.code, "PERMISSION_DENIED");
    assert.equal(result.structuredContent.error.reason, scope);
  }
  assert.equal(calls.length, 0);
});

test("compact domain dispatch checks independent grants and preserves native errors", async (t) => {
  const { sessions, calls, s } = await fakeSession(t, { workspace_diag: true, observe: false });
  const { call } = await setup(t, "compact", { sessions });
  const invoke = (tool, operation, args = {}) => call("remote_" + tool, { session_id: "s", operation, ...args });
  await invoke("fs", "stat", { path: "test" });
  assert.equal((await invoke("fs", "rollback", { operation_id: "edit", path: "file", backup_path: "file.bak" })).structuredContent.error.code, "PERMISSION_DENIED");
  assert.equal((await invoke("observe", "screenshot")).structuredContent.error.code, "PERMISSION_DENIED");
  s.permissions = permissions.parse({ workspace_exec: true, network_tunnel: true, browser_bridge: true });
  await invoke("exec", "run", { operation_id: "job", command: "example" });
  await invoke("exec", "output", { operation_id: "job" });
  await invoke("fs", "transfer_status", { operation_id: "transfer" });
  await invoke("tunnel", "list");
  await invoke("status", "vpn_health");
  await invoke("browser", "tabs");
  assert.deepEqual(calls.map((c) => c.method), ["fs", "exec_run", "exec_output", "files", "tunnel_list", "vpn_health", "browser"]);
  assert.deepEqual(calls[2].args, { operation_id: "job" });
  assert.equal(calls[3].args.operation, "status");
  assert.ok(calls.every((c) => !("session_id" in c.args)));
  s.native.request = async () => { throw new Failure("UNSUPPORTED_METHOD"); };
  assert.equal((await invoke("browser", "tabs")).structuredContent.error.code, "NOT_SUPPORTED_YET");
  s.status.human_paused = true;
  assert.equal((await invoke("browser", "tabs")).structuredContent.error.code, "CONTROL_DENIED");
});

test("browser host selection and launcher safety", () => {
  assert.equal(browserHost({ name: "codex-mcp-client" }), "codex");
  assert.equal(browserHost({ name: "dsh-mcp-client" }), "deepseek-harness");
  for (const name of ["Antigravity", "agy", "AGY-mcp-client", "my-antigravity-mcp-client"])
    assert.equal(browserHost({ name }), "antigravity");
  assert.equal(browserHost({ name: "unknown" }), undefined);
  assert.equal(browserHost(undefined), undefined);
  for (const word of ["browser_launch_url", "pairing_command", "crossdesk_get_session", "remote_status", "25000"])
    assert.ok(browserNextStep("antigravity").includes(word));
});

test("compact video preference applies once and a preview failure preserves the session", async (t) => {
  const sessions = new Sessions(await storeFor(t), "off");
  const seen = [];
  sessions.connectSaved = async (alias, mode, display) => {
    assert.deepEqual([alias, mode, display], ["old", "observe", 0]);
    return { session_id: "saved", state: "ready" };
  };
  sessions.videoSettings = async (p) => {
    seen.push(p);
    if (p.video_mode === "paused") throw new Failure("VIDEO_SETTINGS_UNSUPPORTED");
    return { video_mode: p.video_mode };
  };
  const { call } = await setup(t, "compact", { sessions });
  const saved = await call("remote_connect", { device_alias: "old", video_mode: "paused" });
  assert.equal(saved.structuredContent.session_id, "saved");
  assert.equal(saved.structuredContent.video_error.code, "VIDEO_SETTINGS_UNSUPPORTED");
  const panel = await call("remote_connect", { video_mode: "ai_throttle" });
  const { view_id } = panel.structuredContent;
  assert.equal(seen.length, 1);
  sessions.waitForConnection = async () => ({ view_id, session_id: "panel", state: "ready" });
  const poll = () => call("remote_status", { operation: "get_session", view_id });
  assert.equal((await poll()).structuredContent.video_settings.video_mode, "ai_throttle");
  await poll();
  assert.deepEqual(seen, [
    { session_id: "saved", video_mode: "paused" },
    { session_id: "panel", video_mode: "ai_throttle" },
  ]);
});

test("desktop filters, stale references and human takeover stay scoped to the session", async (t) => {
  const { sessions, s, calls } = await fakeSession(t, { desktop_control: true });
  const { call } = await setup(t, "compact", { sessions });
  await call("remote_observe", { operation: "tree", pid: 5, max_depth: 2, session_id: "s" });
  assert.deepEqual(calls[0].args, { operation: "tree", pid: 5, max_depth: 2, max_nodes: 128 });
  const stale = await call("remote_act", { session_id: "s", operation_id: "press", operation: "desktop_action",
    action: { operation: "press", snapshot_id: "other_snapshot", element_id: 0 } });
  assert.equal(stale.structuredContent.error.code, "STALE_UI_SNAPSHOT");
  const handoff = (operation) => call("remote_handoff", { session_id: "s", operation });
  await handoff("pause");
  await handoff("resume");
  assert.deepEqual(calls.slice(1).map((c) => c.args), [{ enabled: false }, { enabled: true }]);
  assert.equal((await handoff("take_over")).structuredContent.error.code, "NOT_READY");
  const v = sessions.create("browser");
  v.session = s.id;
  v.ready = true;
  s.native.viewerInputSupported = true;
  s.native.request = async (method, args) => {
    calls.push({ method, args });
    return { human_paused: true };
  };
  await handoff("take_over");
  assert.deepEqual(calls.at(-1), { method: "viewer_control", args: { operation: "take_over", owner: v.id } });
  assert.equal((await handoff("resume")).structuredContent.error.code, "CONTROL_DENIED");
  assert.equal(calls.length, 4);
});

test("legacy transfers keep their native interface but cannot bypass explicit workspace restrictions", async (t) => {
  const { sessions, calls, s } = await fakeSession(t, undefined);
  const { call } = await setup(t, "full", { sessions });
  const status = () => call("crossdesk_files_status", { session_id: "s", operation_id: "transfer" });
  await status();
  assert.equal(calls[0].method, "files");
  s.device.permissions = s.permissions = permissions.parse({ desktop_control: true });
  assert.equal((await status()).structuredContent.error.code, "PERMISSION_DENIED");
  assert.equal(calls.length, 1);
});

test("both catalogs validate route choices and reject untrusted LAN hints before credential access", async (t) => {
  const store = await storeFor(t, [{ ...legacy, route_policy: "lan-first" }]);
  let reads = 0;
  store.password = async () => { reads++; throw new Failure("AUTH_REQUIRED"); };
  for (const mode of ["full", "compact"]) {
    const sessions = new Sessions(store, "off", undefined, undefined, "auto", { lan_hint: "trusted.test" });
    const { list, call } = await setup(t, mode, { sessions });
    const tool = mode === "full" ? "crossdesk_connect" : "remote_connect";
    const fields = (await list()).find((d) => d.name === tool).inputSchema.properties;
    assert.deepEqual(fields.video_mode.enum, ["live", "paused", "ai_throttle"]);
    assert.deepEqual(fields.route_policy.enum, ["auto", "lan-first", "turn-tcp"]);
    assert.equal(fields.lan_hint.type, "string");
    const connect = async (args) => (await call(tool, { device_alias: legacy.alias, ...args })).structuredContent.error.code;
    for (const args of [{ route_policy: "invalid" }, { lan_hint: "bad host" }, { video_mode: "idle" }])
      assert.equal(await connect(args), "INVALID_ARGUMENT");
    assert.equal(await connect({ lan_hint: "other.test" }), "LAN_HINT_NOT_AUTHORIZED");
    assert.equal(await connect({ route_policy: "lan-first", lan_hint: "other.test" }), "LAN_HINT_NOT_AUTHORIZED");
    assert.equal(sessions.views.size, 0);
  }
  assert.equal(reads, 0);
});

test("compact capture wakes video via screenshot only and keeps the original observe alias", async (t) => {
  const { sessions, s, calls } = await fakeSession(t, { observe: true });
  Object.assign(s.status, { video_mode: "paused", active_route: "relay", video_ready: false, control_ready: true });
  s.native.connection = { video_mode: "paused", route_policy: "lan-first", lan_hint: "host.test" };
  s.native.request = async (method, args, timeout) => {
    calls.push({ method, args, timeout });
    return { mime_type: "image/png", data: "AA==", metadata: { observation_id: "frame" } };
  };
  const { call } = await setup(t, "compact", { sessions });
  const args = { session_id: s.id, operation: "screenshot" };
  assert.equal((await call("remote_capture", { ...args, after_frame_id: 1 })).structuredContent.error.code, "GENERATION_REQUIRED");
  assert.equal((await call("remote_capture", { ...args, route_policy: "auto" })).structuredContent.error.code, "INVALID_ARGUMENT");
  const shot = await call("remote_capture", args);
  assert.equal(shot.content[1].type, "image");
  assert.deepEqual(shot.structuredContent.metadata, {
    observation_id: "s_frame", video_mode: "paused", route_policy: "lan-first", active_route: "relay",
  });
  await call("remote_observe", { ...args, timeout_ms: 0 });
  assert.deepEqual(calls, [
    { method: "screenshot", args: {}, timeout: 6500 },
    { method: "screenshot", args: { timeout_ms: 0 }, timeout: 3000 },
  ]);
});

test("zero-frame saved and panel connections pass video and routing through native startup and recovery",
  { timeout: 12000 }, async (t) => {
    const store = await storeFor(t, [{ ...legacy, tags: ["lab"], permissions: { workspace_diag: true } }]);
    store.password = async () => "";
    // A local stdio peer deliberately never produces frames. Echo the actual CLI
    // route flags separately from the session profile to catch dropped arguments.
    const binary = join(store.directory, "fixture-agent.cjs");
    // Windows cannot execute a shebang. Route only this fixture through Node
    // for both execFile (doctor) and spawn (agent), preserving argv and pipes.
    const spawn = ChildProcess.prototype.spawn;
    t.mock.method(ChildProcess.prototype, "spawn", function (options) {
      if (options.file === binary)
        options = { ...options, file: process.execPath, args: [process.execPath, ...options.args] };
      return spawn.call(this, options);
    });
    await writeFile(binary, `
const hello = { protocol: "crossdesk-automation/1", terminal_protocol: "ansi/1",
  video_transport: "loopback-websocket/1", video_protocols: ["h264-annexb/1", "nv12/1"],
  video_decoders: ["auto", "software"] };
if (process.argv[2] === "doctor") {
  console.log(JSON.stringify(Object.fromEntries(Object.entries(hello).map(([k,v]) => ["automation_" + k, v]))));
} else {
  const { Socket } = require("node:net");
  new Socket({ fd: 3, readable: true, writable: false }).resume();
  const flag = name => process.argv[process.argv.indexOf(name) + 1];
  const status = { state: "ready", control_ready: true, video_ready: false, frame_age_ms: null,
    active_route: "relay", flags: [flag("--route-policy"), flag("--lan-hint")],
    preview_supported: true, preview_fps: 1, settings: [] };
  require("node:readline").createInterface({ input: process.stdin }).on("line", line => {
    const { id, method, ...args } = JSON.parse(line);
    if (method === "connect") status.video_mode = args.video_mode;
    if (method === "video_settings") {
      status.settings.push(args);
      if (args.fps === 0) status.video_mode = "paused";
      if (args.video_mode) status.video_mode = args.video_mode;
    }
    console.log(JSON.stringify({ id, ok: true, result: method === "hello" ? hello : status }));
  });
}
`);
    const lan_hint = "host.test:52888";
    const sessions = new Sessions(store, "off", binary, undefined, "auto", { lan_hint });
    t.after(() => sessions.close());
    const { call } = await setup(t, "compact", { sessions });
    const options = { route_policy: "lan-first", lan_hint, video_mode: "ai_throttle" };
    const saved = (await call("remote_connect", { device_alias: legacy.alias, ...options })).structuredContent;
    assert.equal(saved.state, "ready", JSON.stringify(saved.error));
    assert.equal(saved.control_ready, true);
    assert.equal(saved.video_ready, false);
    assert.equal(saved.video_mode, options.video_mode);
    assert.deepEqual(saved.flags, [options.route_policy, lan_hint]);
    assert.deepEqual(saved.settings, []);
    assert.deepEqual(saved.tags, ["lab"]);
    assert.equal(saved.permissions.workspace_diag, true);
    const session_id = saved.session_id;
    const status = async () => (await call("remote_status", { operation: "get_session", session_id })).structuredContent;
    const settings = (fps) => call("remote_act", { operation: "video_settings", session_id, fps });
    assert.equal((await settings(7)).structuredContent.error.code, "INVALID_ARGUMENT");
    assert.equal((await settings(0)).structuredContent.video_mode, "paused");
    await sessions.setRecovery(session_id, true, 1);
    const old = sessions.active.get(session_id);
    Object.assign(old.status, { state: "failed", error: "connection_lost" });
    const recovering = await status();
    assert.equal(recovering.state, "reconnecting");
    assert.equal(recovering.control_ready, false);
    assert.equal(recovering.active_route, "unknown");
    await old.recovering;
    const next = await status();
    assert.notEqual(next.session_id, session_id);
    assert.equal(next.recovered_from, session_id);
    assert.equal(next.video_mode, "paused");
    assert.equal(next.route_policy, "lan-first");
    assert.equal(next.lan_hint, lan_hint);
    assert.equal(next.active_route, "relay");
    assert.deepEqual(next.flags, saved.flags);
    assert.ok(next.settings.every((p) => !("fps" in p)));
    await sessions.disconnect(next.session_id);

    const panel = await call("remote_connect", { video_mode: "ai_throttle" });
    const view = sessions.view(panel.structuredContent.view_id);
    const connected = await sessions.connectUI(view, { device_alias: legacy.alias, route_policy: "turn-tcp" });
    assert.equal(connected.video_mode, "ai_throttle");
    assert.equal(connected.flags[0], "turn-tcp");
    assert.equal(view.pendingVideo, undefined);
  });

test("remote wait uses one desktop request, extends native timeout and scopes the snapshot", async (t) => {
  const { sessions, calls, s } = await fakeSession(t, { observe: true });
  const { call } = await setup(t, "compact", { sessions });
  s.status.capabilities = { remote_wait_ui: true };
  s.native.request = async (method, args, timeout) => {
    calls.push({ method, args, timeout });
    return { matched: true, snapshot_id: "ui_1", elements: [{ name: "Submit" }] };
  };
  const wait = { session_id: "s", operation: "wait_ui", scope: "windows", role: "button",
    text: "Submit", pid: 8, case_sensitive: true, condition: "present", timeout_ms: 15000 };
  const { structuredContent: result } = await call("remote_act", wait);
  assert.equal(result.snapshot_id, "s_ui_1");
  assert.deepEqual(result.matches, [{ name: "Submit" }]);
  const { session_id, ...args } = wait;
  assert.deepEqual(calls, [{ method: "desktop", args, timeout: 20000 }]);
  const invalid = await call("remote_act", { ...wait, timeout_ms: 15001 });
  assert.equal(invalid.structuredContent.error.code, "INVALID_ARGUMENT");
  s.permissions.observe = false;
  assert.equal((await call("remote_act", wait)).structuredContent.error.code, "PERMISSION_DENIED");
  assert.equal(calls.length, 1);
});

test("legacy wait polls and never infers absence from a partial tree", async (t) => {
  const { sessions, calls, s } = await fakeSession(t, { observe: true });
  s.native.request = async (method, args) => {
    calls.push({ method, args });
    return { elements: [], truncated: calls.length === 1 };
  };
  const query = { session_id: "s", condition: "absent", text: "pending", timeout_ms: 1500 };
  assert.equal((await sessions.waitUI(query)).matched, true);
  assert.deepEqual(calls.map((c) => c.args.operation), ["tree", "tree"]);
  calls.length = 0;
  assert.deepEqual(await sessions.waitUI({ ...query, timeout_ms: 0 }),
    { matched: false, wait_timed_out: true, search_incomplete: true });
});

test("full and compact reject malformed tunnel, exec and fs requests before dispatch", async (t) => {
  const { sessions, calls } = await fakeSession(t, { workspace_exec: true, workspace_diag: true, network_tunnel: true });
  for (const mode of ["compact", "full"]) {
    const { call } = await setup(t, mode, { sessions });
    for (const [tool, args] of [
      ["exec", { command: "x" }], ["exec", { operation_id: "id", command: " " }],
      ["exec", { command: "x", operation_id: "id", timeout_ms: 0 }],
      ["tunnel", { operation: "open_forward", target_port: 80 }],
      ["tunnel", { operation: "open_forward", target_host: "host", target_port: 0 }],
      ["tunnel", { operation: "open_socks5", local_port: 65536 }],
      ["tunnel", { operation: "open_socks5", listen_host: "0.0.0.0" }],
      ["tunnel", { operation: "close" }], ["tunnel", { operation: "list", local_port: 99 }],
      ["fs", { operation: "grep", path: "test" }],
      ["fs", { operation: "read_lines", path: "test", start_line: 30, end_line: 2 }],
      ["fs", { operation: "tail", path: "test", lines: 1001 }],
      ["fs", { operation: "patch", path: "test", target: "old", replacement: "new" }],
      ["fs", { operation: "rollback", path: "test", operation_id: "id" }],
    ]) {
      const result = await call((mode === "full" ? "crossdesk_" : "remote_") + tool, {
        session_id: "s", ...(mode === "compact" && tool === "exec" && { operation: "run" }), ...args,
      });
      assert.equal(result.structuredContent.error?.code, "INVALID_ARGUMENT", JSON.stringify(args));
    }
  }
  assert.equal(calls.length, 0);
});

test("mux method names, file ranges, browser target, filters and profile defaults reach native", async (t) => {
  const { sessions, calls, s } = await fakeSession(t, {
    workspace_exec: true, workspace_diag: true, network_tunnel: true, browser_bridge: true,
  });
  s.device.virtual_hosts = { app: "192.0.2.1" };
  s.device.tunnel_allowlist = ["app:443"];
  s.device.vpn_profile = { process: "client", probe_host: "app", probe_port: 443 };
  const { call } = await setup(t, "compact", { sessions });
  const invoke = async (tool, operation, args) => {
    const result = await call("remote_" + tool, { session_id: "s", operation, ...args });
    assert.equal(result.isError, undefined, JSON.stringify(result.structuredContent));
    return calls.at(-1);
  };
  for (const op of ["status", "output", "cancel"])
    assert.deepEqual(await invoke("exec", op, { job_id: "job" }), { method: "exec_" + op, args: { job_id: "job" } });
  assert.deepEqual(await invoke("fs", "read_lines", { path: "a", start_line: 2, limit: 20 }),
    { method: "fs", args: { operation: "read_lines", path: "a", start_line: 2, end_line: 21 } });
  assert.deepEqual(await invoke("browser", "tabs", { tab_id: "tab", port: 9222 }),
    { method: "browser", args: { operation: "tabs", target_id: "tab", port: 9222 } });
  assert.deepEqual(await invoke("tunnel", "open_forward", { local_port: 0, target_host: "app", target_port: 443 }),
    { method: "tunnel_open", args: { mode: "forward", listen_port: 0, target_host: "app", target_port: 443,
      virtual_hosts: s.device.virtual_hosts, tunnel_allowlist: ["app:443"],
      vpn_profile: { process_name: "client", probe_host: "192.0.2.1", probe_port: 443 } } });
  assert.equal((await invoke("tunnel", "open_socks5", {})).args.mode, "socks5");
  assert.deepEqual(await invoke("tunnel", "close", { tunnel_id: "local" }),
    { method: "tunnel_close", args: { tunnel_id: "local" } });
  assert.deepEqual(await invoke("status", "vpn_health", { process_name: "override" }),
    { method: "vpn_health", args: { process_name: "override", probe_host: "192.0.2.1", probe_port: 443 } });
  const filters = { focused_only: true, text_contains: "abc", role_filter: "text", window_title_contains: "window" };
  assert.deepEqual((await invoke("capture", "tree", filters)).args,
    { operation: "tree", max_nodes: 128, max_depth: 8, ...filters });
});

test("VPN recovery only wakes authorized video on explicit request, otherwise requests handoff", async (t) => {
  const { sessions, calls, s } = await fakeSession(t, { network_tunnel: true });
  s.native.request = async (method, args) => {
    calls.push({ method, args });
    if (method === "tunnel_open") throw new Failure("VPN_PROCESS_DOWN");
    if (method === "vpn_health") return { healthy: false, reason: "VPN_ROUTE_DOWN" };
    if (method === "video_settings") return { preview_request: 5, video_mode: "live" };
    return { preview_ack: 5, preview_accepted: true, state: "ready" };
  };
  const params = { session_id: "s", auto_wake: true };
  assert.deepEqual(await sessions.vpnHealth(params),
    { healthy: false, reason: "VPN_ROUTE_DOWN", recovery_action: "woke_video_for_vpn_check" });
  assert.deepEqual(calls[1], { method: "video_settings", args: { fps: 1 } });
  s.status.capabilities = { headless: true };
  assert.deepEqual(await sessions.tunnelOp({ ...params, operation: "open_socks5" }),
    { healthy: false, reason: "VPN_PROCESS_DOWN", recovery_action: "handoff_required" });
  s.status.capabilities.headless = false;
  assert.equal((await sessions.vpnHealth({ ...params, auto_wake: false })).recovery_action, "handoff_required");
  assert.equal(calls.filter((c) => c.method === "video_settings").length, 1);
});
