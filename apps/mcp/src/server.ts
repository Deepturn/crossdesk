import { readFile } from "node:fs/promises";
import { VERSION } from "./version.js";
import { z } from "zod";
import { McpServer } from "@modelcontextprotocol/server";
import type {
  CallToolResult,
  ClientCapabilities,
  ServerContext,
} from "@modelcontextprotocol/server";
import {
  getUiCapability,
  registerAppResource,
  registerAppTool,
  RESOURCE_MIME_TYPE,
} from "@modelcontextprotocol/ext-apps/server";
import {
  compactTools, inputSchema, execCommand, execStatus, fsOp, tunnelOp, vpnHealth, browserOp, type Definition,
} from "./compact-tools.js";
import { deviceFilter } from "./store.js";
import { Sessions, type View } from "./sessions.js";
import { BrowserPanel } from "./browser.js";
import { browserHost } from "./browser-host.js";
import { TerminalPanel } from "./terminal.js";
import { uiAction, uiSchemas, type UIAction } from "./ui-actions.js";
import {
  id,
  alias,
  mode,
  videoMode,
  type ToolsetMode,
  action,
  actionWait,
  screenshot,
  Failure,
  failure,
  parse,
  token,
  type Data,
} from "./common.js";

const resource = "ui://crossdesk/viewer.html";
const uiNames: Record<UIAction, string> = {
  ready: "crossdesk_ui_ready",
  devices: "crossdesk_ui_list_devices",
  status: "crossdesk_ui_get_session",
  connect: "crossdesk_ui_connect",
  video_open: "crossdesk_video_open",
  preview: "crossdesk_ui_preview",
  control: "crossdesk_viewer_control",
  unlock: "crossdesk_ui_unlock",
  recovery: "crossdesk_ui_recovery",
  input: "crossdesk_ui_input",
  audio: "crossdesk_ui_audio",
};
function output(value: Data, meta?: Data): CallToolResult {
  const data = { ...value };
  const content: any[] = [];
  if (data.mime_type === "audio/wav" && typeof data.data === "string") {
    content.push({ type: "audio", mimeType: data.mime_type, data: data.data });
    delete data.data;
  }
  if (data.mime_type === "image/png" && typeof data.data === "string") {
    content.push({ type: "image", mimeType: data.mime_type, data: data.data });
    delete data.data;
  }
  if (data.observation?.data) {
    content.push({
      type: "image",
      mimeType: data.observation.mime_type,
      data: data.observation.data,
    });
    data.observation = { ...data.observation };
    delete data.observation.data;
  }
  if (Array.isArray(data.observations)) data.observations = data.observations.map((observation: Data) => {
    const { data: bytes, ...metadata } = observation;
    if (bytes) content.push({ type: "image", mimeType: observation.mime_type, data: bytes });
    return metadata;
  });
  content.unshift({ type: "text", text: JSON.stringify(data) });
  return { content, structuredContent: data, ...(meta ? { _meta: meta } : {}) };
}
export function createServer(
  sessions: Sessions,
  browser: BrowserPanel,
  terminal: TerminalPanel,
  toolset: ToolsetMode = "full",
): McpServer {
  const server = new McpServer(
    { name: "crossdesk-mcp", version: VERSION },
    {
      capabilities: { tools: {}, resources: {} },
      instructions: [
        "Use the local panel for authorization. Never request passwords in chat or pass them in model tools.",
        "Immediately open browser_launch_url even if connected (Codex: open_in_codex, browser, right sidebar; DeepSeek Harness plugin opens it automatically; Antigravity: built-in/local browser). Never fetch, read or quote the one-time launcher. If unavailable show pairing_command. Renew expired launchers with the same view_id, without reconnecting.",
        "Show terminal_command for a separate interactive terminal. Never capture the viewer.",
        `For pending tasks poll ${toolset === "full" ? "crossdesk_get_session" : "remote_status operation=get_session"} with view_id and wait_ms=25000. Repeat on timeout or authorized recovery, without chat confirmation. Stop on closed/failed or cancellation. Never auto-reconnect.`,
        "Reuse the returned session_id and fresh observations. Prefer desktop_action. Focus a visible lock-screen password field and screenshot before unlock, poll unlock_request_id, then verify visually.",
        "Submission is not confirmation. Never replay uncertain operations. Only the user panel can resume a human pause.",
      ].join(" "),
    },
  );
  const full = new Map<string, Definition>();
  const host = (ctx: ServerContext) => {
    const envelope = ctx.mcpReq.envelope as Data | undefined;
    const info = envelope
      ? envelope["io.modelcontextprotocol/clientInfo"]
      : server.server.getClientVersion();
    // Client identity selects a presentation default, never authorization.
    return browserHost(info);
  };
  const supported = (ctx: ServerContext) => {
    const envelope = ctx.mcpReq.envelope as Data | undefined;
    const caps = envelope
      ? envelope["io.modelcontextprotocol/clientCapabilities"]
      : server.server.getClientCapabilities();
    return (
      getUiCapability((caps ?? {}) as ClientCapabilities)?.mimeTypes?.includes(
        RESOURCE_MIME_TYPE,
      ) ?? false
    );
  };
  const apps = (ctx: ServerContext) =>
    sessions.policy === "apps" && supported(ctx);
  const openPanel = async (v: View, ctx: ServerContext) => v.panel === "browser" ? browser.open(v, host(ctx))
    : v.panel === "terminal" ? terminal.open(v) : sessions.describe(v);
  const viewResult = (v: View, result: Data) =>
    output(
      result,
      v.panel === "apps"
        ? {
            "crossdesk/ui": {
              view_id: v.id,
              view_generation: v.generation,
              ui_token: v.secret,
            },
          }
        : undefined,
    );
  const destructive = new Set([
    "crossdesk_action", "crossdesk_desktop_action", "crossdesk_unlock", "crossdesk_clipboard_set",
    "crossdesk_files_transfer", "crossdesk_files_cancel", "crossdesk_system_command", "crossdesk_drag_across",
    "crossdesk_exec", "crossdesk_exec_status", "crossdesk_fs", "crossdesk_browser", "crossdesk_tunnel",
  ]);
  const add = <T extends z.ZodType>(
    name: string,
    schema: T,
    description: string,
    run: (p: z.output<T>, ctx: ServerContext) => Promise<CallToolResult>,
    options: Pick<Definition, "ui" | "app" | "readOnly"> = {},
  ) => {
    full.set(name, { name, schema, description, run: run as Definition["run"], destructive: destructive.has(name), ...options });
  };
  const annotations = (d: Definition) =>
    d.readOnly ? { readOnlyHint: true } : { destructiveHint: d.destructive };
  const register = (d: Definition) => {
    const { name, description, schema, run } = d;
    const config = {
      description,
      inputSchema: schema,
      annotations: annotations(d),
      ...(d.ui || d.app
        ? {
            _meta: {
              ui: {
                ...(d.ui ? { resourceUri: resource } : {}),
                visibility: d.app
                  ? ["app" as const]
                  : ["model" as const, "app" as const],
              },
            },
          }
        : {}),
    };
    if (d.ui || d.app)
      registerAppTool(
        server,
        name,
        { ...config, _meta: config._meta! },
        (p, ctx) => run(p as Data, ctx),
      );
    else server.registerTool(name, config, (p, ctx) => run(p as Data, ctx));
  };
  add(
    "crossdesk_open",
    z.strictObject({ device_alias: alias.optional() }),
    "Open the local authorization panel. Open browser_launch_url immediately without reading it. Never ask for passwords in chat.",
    async (p, ctx) => {
      if (p.device_alias) await sessions.store.device(p.device_alias);
      const v = sessions.create(
        sessions.choose(supported(ctx), !!host(ctx)),
        p.device_alias,
      );
      return viewResult(
        v,
        await openPanel(v, ctx),
      );
    },
    { ui: true },
  );
  add(
    "crossdesk_open_browser",
    z.strictObject({ view_id: id.optional() }),
    "Open a browser panel or renew an expired launcher by view_id without reconnecting.",
    async (p, ctx) => {
      if (!["auto", "browser"].includes(sessions.policy))
        throw new Failure("PANEL_POLICY_DENIED");
      const v = p.view_id
        ? sessions.view(p.view_id)
        : sessions.create("browser");
      if (v.panel !== "browser") {
        await sessions.revokeVideo(v);
        v.panel = "browser";
        v.generation++;
        v.secret = token();
        v.ready = false;
        v.created = Date.now();
      }
      return output(await browser.open(v, host(ctx)));
    },
  );
  add(
    "crossdesk_list_devices",
    deviceFilter,
    "List saved devices matching all tags and permissions. No credentials or online discovery.",
    async (p) => output({ devices: await sessions.store.list(p) }),
    { readOnly: true },
  );
  add(
    "crossdesk_connect",
    z.strictObject({
      device_alias: alias,
      mode: mode.default("observe"),
      display_index: z.int().min(0).max(63).default(0),
    }),
    "Connect a saved authorized alias. Open browser_launch_url even when ready. On AUTH_REQUIRED use the local panel.",
    async (p, ctx) => {
      const selected = sessions.choose(supported(ctx), !!host(ctx));
      // Reserve panel capacity before starting a connection. Once connected,
      // panel setup errors must not hide the live session from the caller.
      const v = sessions.create(selected, p.device_alias);
      let result: Data;
      try {
        result = await sessions.connectSaved(
          p.device_alias,
          p.mode,
          p.display_index,
          ctx.mcpReq.signal,
        );
      } catch (error) {
        sessions.views.delete(v.id);
        throw error;
      }
      v.session = result.session_id;
      let panelResult: Data;
      try { panelResult = await openPanel(v, ctx); }
      catch (error) { panelResult = { ...sessions.describe(v), panel_error: failure(error) }; }
      return viewResult(v, {
        ...result,
        ...panelResult,
        state: result.state,
      });
    },
    { ui: true },
  );
  add(
    "crossdesk_get_session",
    z.strictObject({
      session_id: id.optional(),
      view_id: id.optional(),
      wait_ms: z.int().min(0).max(25000).optional(),
      unlock_request_id: id.optional(),
    }),
    "Supply session_id or view_id. Poll connection, recovery or unlock_request_id for up to 25000 ms.",
    async (p, ctx) => {
      if (!!p.session_id === !!p.view_id)
        throw new Failure("SELECT_ONE_SESSION");
      if (p.unlock_request_id) return output(await sessions.waitForUnlock(
        p.session_id, p.view_id, p.unlock_request_id, p.wait_ms ?? 25000, ctx.mcpReq.signal,
      ));
      if (p.session_id && p.wait_ms) return output(await sessions.waitForSession(p.session_id, p.wait_ms, ctx.mcpReq.signal));
      return output(p.view_id
        ? await sessions.waitForConnection(p.view_id, p.wait_ms ?? 25000, ctx.mcpReq.signal)
        : await sessions.status(p.session_id, undefined, ctx.mcpReq.signal));
    },
    { readOnly: true },
  );
  add("crossdesk_desktop", z.strictObject({ session_id: id,
    operation: z.enum(["capabilities", "windows", "tree"]), pid: z.int().min(0).max(2147483647).optional(),
    snapshot_id: id.optional(), element_id: z.int().min(0).max(127).optional(),
    max_nodes: z.int().min(1).max(128).default(128), max_depth: z.int().min(0).max(16).default(8),
  }).refine((p) => (p.snapshot_id === undefined) === (p.element_id === undefined) &&
    !(p.snapshot_id && p.pid !== undefined)),
    "Inspect windows or UI tree by pid or snapshot_id + element_id. Snapshots expire in 30s.",
    async (p, ctx) => output(await sessions.desktop(p, ctx.mcpReq.signal)), { readOnly: true });
  const target = { snapshot_id: id, element_id: z.int().min(0).max(127) };
  add("crossdesk_desktop_action", z.strictObject({ session_id: id, operation_id: id,
    action: z.discriminatedUnion("operation", [
      z.strictObject({ operation: z.literal("activate"), ...target }),
      z.strictObject({ operation: z.literal("press"), ...target }),
      z.strictObject({ operation: z.literal("focus"), ...target }),
      z.strictObject({ operation: z.literal("set_value"), ...target, value: z.string().max(16384)
        .refine((value) => Buffer.byteLength(value) <= 16384 && !value.includes("\0")) }),
      z.strictObject({ operation: z.literal("launch"), application: z.string().min(1).max(4096) }),
      z.strictObject({ operation: z.literal("open_url"), url: z.string().url().max(4096)
        .refine((value) => /^https?:\/\//.test(value)) }),
    ]),
  }),
    "Control a window or element, launch an app or open HTTP(S). Snapshots are consumed. Verify afterward.",
    async (p, ctx) => output(await sessions.desktop(p, ctx.mcpReq.signal)));
  add("crossdesk_wait_ui", z.strictObject({ session_id: id,
    scope: z.enum(["tree", "windows"]).default("tree"), pid: z.int().min(0).max(2147483647).optional(),
    text: z.string().min(1).max(256).optional(), role: z.string().min(1).max(128).optional(),
    condition: z.enum(["present", "absent"]).default("present"), case_sensitive: z.boolean().default(false),
    timeout_ms: z.int().min(0).max(25000).default(5000),
  }).refine((p) => !!p.text || !!p.role),
    "Wait for text or role. An incomplete tree cannot confirm absence.",
    async (p, ctx) => output(await sessions.waitUI(p, ctx.mcpReq.signal)), { readOnly: true });
  add("crossdesk_audio", z.strictObject({ session_id: id, enabled: z.boolean() }),
    "Toggle remote audio. Panel playback requires user action.",
    async (p, ctx) => output(await sessions.audio(p, false, ctx.mcpReq.signal)));
  add("crossdesk_audio_capture", z.strictObject({ session_id: id, duration_ms: z.int().min(100).max(10000).default(3000) }),
    "Capture a bounded mono WAV and restore audio settings.",
    async (p, ctx) => output(await sessions.audio(p, true, ctx.mcpReq.signal)), { readOnly: true });
  add("crossdesk_list_sessions", z.strictObject({}),
    "List active sessions, displays and control state.",
    async () => output(await sessions.listSessions()), { readOnly: true });
  add("crossdesk_set_recovery", z.strictObject({ session_id: id, enabled: z.boolean(),
    max_attempts: z.int().min(1).max(5).default(3) }),
    "Toggle bounded recovery for a saved authorized device. Use the new session_id and a fresh screenshot.",
    async (p) => output(await sessions.setRecovery(p.session_id, p.enabled, p.max_attempts)));
  add("crossdesk_capture_displays", z.strictObject({ session_id: id,
    display_indices: z.array(z.int().min(0).max(63)).min(1).max(8)
      .refine((values) => new Set(values).size === values.length).optional(),
    max_edge: z.int().min(64).max(2048).default(1024) }),
    "Capture displays and restore selection. capture_id lasts 30s.",
    async (p, ctx) => output(await sessions.captureDisplays(p, ctx.mcpReq.signal)));
  add("crossdesk_drag_across", z.strictObject({ session_id: id, operation_id: id, capture_id: id,
    path: z.array(z.strictObject({ display_index: z.int().min(0).max(63),
      x: z.number().finite().min(0).max(8192), y: z.number().finite().min(0).max(8192) })).min(2).max(32),
    button: z.enum(["left", "right", "middle"]).default("left"),
    duration_ms: z.int().min(100).max(10000).default(500) }),
    "Drag using coordinates from matching capture_id images.",
    async (p, ctx) => output(await sessions.dragAcross(p, ctx.mcpReq.signal)));
  add("crossdesk_video_settings", z.strictObject({ session_id: id,
    video_mode: videoMode.optional(),
    fps: z.literal([0, 1, 8, 15, 30, 60, 120, 144]).optional(),
    width: z.int().min(2).max(3840).refine((value) => value % 2 === 0).optional(),
    height: z.int().min(2).max(2160).refine((value) => value % 2 === 0).optional(),
    quality: z.int().min(0).max(2).optional(), max_bitrate_bps: z.int().min(128000).max(100000000).optional() }),
    "Adjust preview after releasing held inputs. Check acceptance.",
    async (p, ctx) => output(await sessions.videoSettings(p, ctx.mcpReq.signal)));
  add(
    "crossdesk_screenshot",
    screenshot,
    "Capture PNG. Use its coordinates for input. after_frame_id requires generation.",
    async (p, ctx) => output(await sessions.screenshot(p, ctx.mcpReq.signal)),
    { readOnly: true },
  );
  add(
    "crossdesk_action",
    z.strictObject({
      session_id: id,
      operation_id: id,
      observation_id: id,
      action,
      observe_after: z.boolean().default(true),
      wait: actionWait.optional(),
    }).refine((p) => !p.wait || p.observe_after),
    "Use a fresh observation. Sequence only fixed inputs. Optional wait requires observe_after. Never replay uncertain input.",
    async (p, ctx) => output(await sessions.action(p, ctx.mcpReq.signal)),
  );
  add(
    "crossdesk_unlock",
    z.strictObject({
      session_id: id,
      operation_id: id,
      observation_id: id,
      use_saved: z.boolean().default(true),
    }),
    "Focus the lock field and screenshot first. Use saved secret or local panel only. Poll unlock_request_id and verify visually.",
    async (p, ctx) => {
      let v = [...sessions.views.values()].find((view) => view.session === p.session_id);
      const created = !v;
      if (!v) v = sessions.create(sessions.choose(supported(ctx), !!host(ctx)));
      let result: Data;
      try { result = await sessions.requestUnlock(p, ctx.mcpReq.signal); }
      catch (error) { if (created) sessions.views.delete(v.id); throw error; }
      let panel = sessions.describe(v);
      try {
        if (result.unlock.state === "awaiting_password" && !v.ready) panel = await openPanel(v, ctx);
      } catch (error) { panel.panel_error = failure(error); }
      return viewResult(v, { ...panel, ...result, next_step: result.unlock.next_step });
    },
    { ui: true },
  );
  add(
    "crossdesk_wait",
    z.strictObject({ session_id: id, observation_id: id,
      condition: z.enum(["changed", "stable"]),
      stable_ms: z.int().min(100).max(5000).default(500),
      timeout_ms: z.int().min(0).max(25000).default(5000) }),
    "Wait for region change or stability. Returns a fresh image on match.",
    async (p, ctx) => output(await sessions.waitFor(p, ctx.mcpReq.signal)),
    { readOnly: true },
  );
  add(
    "crossdesk_set_control",
    z.strictObject({ session_id: id, enabled: z.boolean() }),
    "Toggle authorized control. Cannot override human pause.",
    async (p) => output(await sessions.control(p.session_id, p.enabled)),
  );
  add("crossdesk_clipboard_get", z.strictObject({ session_id: id }),
    "Read text clipboard with control authorization.",
    async (p, ctx) => output(await sessions.clipboard({ ...p, operation: "get" }, ctx.mcpReq.signal)),
    { readOnly: true });
  const filePath = z.string().max(4096).refine((path) => !path.includes("\0"));
  add("crossdesk_files_list", z.strictObject({ session_id: id, path: filePath.default(""),
    request_id: z.int().min(1).max(4294967295).optional(), offset: z.int().min(0).default(0) }),
    "List directory (home by default, @roots for roots). Continue with request_id and next_offset.",
    async (p, ctx) => output(await sessions.files({ ...p, operation: "list" }, ctx.mcpReq.signal)),
    { readOnly: true });
  add("crossdesk_files_transfer", z.strictObject({ session_id: id, operation_id: id,
    direction: z.enum(["upload", "download"]), paths: z.array(filePath.min(1)).min(1).max(256),
    destination: filePath.min(1) }),
    "Transfer absolute paths into an existing directory. Poll files_status by operation_id.",
    async (p, ctx) => {
      const { direction, ...args } = p;
      return output(await sessions.files({ ...args, operation: direction }, ctx.mcpReq.signal));
    });
  add("crossdesk_files_status", z.strictObject({ session_id: id, operation_id: id,
    offset: z.int().min(0).default(0) }),
    "Poll transfer until completed, failed or cancelled.",
    async (p, ctx) => output(await sessions.files({ ...p, operation: "status" }, ctx.mcpReq.signal)),
    { readOnly: true });
  add("crossdesk_files_cancel", z.strictObject({ session_id: id, operation_id: id }),
    "Cancel transfer and discard unfinished staging files.",
    async (p, ctx) => output(await sessions.files({ ...p, operation: "cancel" }, ctx.mcpReq.signal)));
  add("crossdesk_system_status", z.strictObject({ session_id: id }),
    "Inspect lock state and secure desktop support.",
    async (p, ctx) => output(await sessions.system({ ...p, command: "status" }, ctx.mcpReq.signal)),
    { readOnly: true });
  add("crossdesk_release_inputs", z.strictObject({ session_id: id }),
    "Cancel current input and release all held keys/buttons.",
    async (p) => output(await sessions.releaseInputs(p.session_id)));
  add("crossdesk_system_command", z.strictObject({ session_id: id, operation_id: id,
    command: z.enum(["lock", "send_sas"]) }),
    "Lock or request Windows secure attention. Verify status afterward.",
    async (p, ctx) => output(await sessions.system(p, ctx.mcpReq.signal)));
  add("crossdesk_clipboard_set", z.strictObject({ session_id: id, operation_id: id,
    text: z.string().max(16384).refine((text) => Buffer.byteLength(text) <= 16384 && !text.includes("\0")) }),
    "Set or clear text clipboard.",
    async (p, ctx) => output(await sessions.clipboard({ ...p, operation: "set" }, ctx.mcpReq.signal)));
  add(
    "crossdesk_select_display",
    z.strictObject({ session_id: id, display_index: z.int().min(0).max(63) }),
    "Select display. Capture a fresh observation before input.",
    async (p) => output(await sessions.display(p.session_id, p.display_index)),
  );
  add(
    "crossdesk_disconnect",
    z.strictObject({ session_id: id }),
    "Disconnect and release inputs and previews.",
    async (p) => output(await sessions.disconnect(p.session_id)),
  );
  add("crossdesk_exec", execCommand, "Run an authorized workspace command once. Query by operation_id.",
    async (p, ctx) => output(await sessions.execCommand(p, ctx.mcpReq.signal)));
  add("crossdesk_exec_status", execStatus, "Poll status, read output or cancel by operation_id.",
    async (p, ctx) => output(await sessions.execStatus(p, ctx.mcpReq.signal)));
  add("crossdesk_fs", fsOp, "Read path or grep pattern with workspace_diag. Writes and transfers require workspace_exec and operation_id. Transfers use paths and destination.",
    async (p, ctx) => output(await sessions.fsOp(p, ctx.mcpReq.signal)));
  add("crossdesk_tunnel", tunnelOp, "Manage authorized tunnels. Forward to target_host and target_port. Close by tunnel_id.",
    async (p, ctx) => output(await sessions.tunnelOp(p, ctx.mcpReq.signal)));
  add("crossdesk_vpn_health", vpnHealth, "Check the saved VPN profile.",
    async (p, ctx) => output(await sessions.vpnHealth(p, ctx.mcpReq.signal)), { readOnly: true });
  add("crossdesk_browser", browserOp, "Use browser_bridge. Click/fill by selector, fill with value, evaluate expression.",
    async (p, ctx) => output(await sessions.browserOp(p, ctx.mcpReq.signal)));
  for (const [name, schema] of Object.entries(uiSchemas)) {
    add(
      uiNames[name as UIAction],
      schema.extend({
        view_id: id,
        view_generation: z.int().min(1),
        ui_token: id,
      }),
      `CrossDesk panel only: ${name}.`,
      async (p, ctx) => {
        if (!apps(ctx)) throw new Failure("PANEL_UNSUPPORTED");
        const { view_id, view_generation, ui_token, ...args } = p;
        const v = sessions.authenticate(view_id, view_generation, ui_token);
        if (v.panel !== "apps") throw new Failure("VIEW_UNAUTHORIZED");
        // Video grants stay in the authenticated app-only response.
        const result = name === "video_open" ? await browser.video(v) : await uiAction(
          sessions,
          v,
          name,
          args,
          ctx.mcpReq.signal,
        );
        if (name === "preview") return {
          content: [{ type: "text", text: "Panel preview frame" }],
          structuredContent: { transport: "mcp-preview/1" },
          _meta: { "crossdesk/preview": result },
        };
        return {
          content: [
            {
              type: "text",
              text: name === "video_open" ? "Video viewer connection" : JSON.stringify(result),
            },
          ],
          structuredContent: result,
        };
      },
      { app: true, readOnly: name === "preview" },
    );
  }
  const definitions = new Map<string, Definition>();
  const tools = toolset === "compact"
    ? [...compactTools(full, sessions, output), ...[...full.values()].filter((d) => d.app)]
    : [...full.values()];
  for (const d of tools) {
    definitions.set(d.name, d);
    register(d);
  }
  registerAppResource(
    server,
    "CrossDesk viewer",
    resource,
    { mimeType: RESOURCE_MIME_TYPE },
    async (uri, ctx) => {
      if (!apps(ctx)) throw new Failure("PANEL_UNSUPPORTED");
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: RESOURCE_MIME_TYPE,
            text: await readFile(
              new URL("./viewer-apps.html", import.meta.url),
              "utf8",
            ),
            _meta: {
              ui: {
                prefersBorder: true,
                csp: { connectDomains: await browser.connectDomains(), resourceDomains: [] },
              },
            },
          },
        ],
      };
    },
  );
  // Request-scoped projection avoids global tool mutations when modern clients
  // send concurrent calls with different capability envelopes.
  server.server.setRequestHandler("tools/list", async (_req, ctx) => ({
    tools: [...definitions.values()]
      .filter((d) => !d.app || apps(ctx))
      .map((d) => {
        const schema = d.listing ?? inputSchema(d.schema);
        if (d.name === "crossdesk_get_session")
          schema.oneOf = [
            { required: ["session_id"] },
            { required: ["view_id"] },
          ];
        return {
          name: d.name,
          description: d.description,
          inputSchema: schema,
          annotations: annotations(d),
          ...((d.ui || d.app) && apps(ctx)
            ? {
                _meta: {
                  ui: {
                    ...(d.ui ? { resourceUri: resource } : {}),
                    visibility: d.app ? ["app"] : ["model", "app"],
                  },
                  ...(d.ui ? { "ui/resourceUri": resource } : {}),
                },
              }
            : {}),
        };
      }),
  }));
  server.server.setRequestHandler("tools/call", async (req, ctx) => {
    try {
      const d = definitions.get(req.params.name);
      if (!d || (d.app && !apps(ctx))) throw new Failure("UNKNOWN_TOOL");
      if (Buffer.byteLength(JSON.stringify(req.params.arguments ?? {})) > 65536)
        throw new Failure("MESSAGE_TOO_LARGE");
      const p = parse(d.schema, req.params.arguments ?? {}) as Data;
      const result = await d.run(p, ctx);
      if (toolset === "compact" && result.structuredContent &&
          ["remote_connect", "remote_status", "remote_act", "remote_handoff"].includes(d.name)) {
        // Only rewrite guidance produced by shared panel/session helpers.
        const data = result.structuredContent as Data;
        const items = [data, data.unlock, ...(Array.isArray(data.sessions) ? data.sessions : [])];
        for (const item of items) {
          if (typeof item?.next_step !== "string") continue;
          item.next_step = item.next_step
            .replace(/crossdesk_get_session(?: \(compact: remote_status operation=get_session\))?/g, "remote_status operation=get_session")
            .replaceAll("crossdesk_connect", "remote_connect")
            .replaceAll("crossdesk_open_browser", "remote_handoff operation=open_browser");
        }
        result.content[0] = { type: "text", text: JSON.stringify(data) };
      }
      return result;
    } catch (error) {
      const value = { error: failure(error) };
      return { ...output(value), isError: true };
    }
  });
  server.server.setRequestHandler("resources/list", async (_req, ctx) => ({
    resources: apps(ctx)
      ? [
          {
            name: "CrossDesk viewer",
            uri: resource,
            mimeType: RESOURCE_MIME_TYPE,
          },
        ]
      : [],
  }));
  return server;
}
