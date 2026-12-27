import { z } from "zod";
import type { CallToolResult, ServerContext, Tool } from "@modelcontextprotocol/server";
import { action, actionWait, alias, connectionOptions, Failure, failure, id, mode, parse, screenshot, type Data } from "./common.js";
import type { Sessions } from "./sessions.js";

const path = z.string().min(1).max(4096).refine((s) => !s.includes("\0"));
const hostname = z.string().min(1).max(253).regex(/^[a-zA-Z0-9._:-]+$/);
const port = z.int().min(1).max(65535);
const text = z.string().min(1).max(32768).refine((s) => !s.includes("\0"));
export const execCommand = z.strictObject({
  session_id: id, operation_id: id, command: text.refine((s) => !!s.trim()), cwd: path.optional(),
  mode: z.enum(["diagnostic", "exec"]).optional(), timeout_ms: z.int().min(1).max(3600000).optional(),
});
export const execStatus = z.strictObject({
  session_id: id, operation_id: id.optional(), job_id: id.optional(),
  operation: z.enum(["status", "output", "cancel"]).default("status"),
  offset: z.int().nonnegative().optional(), limit: z.int().positive().max(65536).optional(),
}).refine((p) => !!p.job_id !== !!p.operation_id &&
  (p.operation === "output" || (p.offset === undefined && p.limit === undefined)));

const line = z.int().positive().max(2147483647);
const fsFields = {
  list: ["path", "request_id", "offset"],
  read_lines: ["path", "start_line", "end_line", "limit"],
  tail: ["path", "lines", "limit"],
  grep: ["path", "pattern", "regex", "case_sensitive", "max_matches", "limit"],
  stat: ["path"], sha256: ["path"],
  patch: ["path", "operation_id", "target", "replacement", "patch", "dry_run", "expected_sha256"],
  rollback: ["path", "operation_id", "backup_path"],
  upload: ["operation_id", "paths", "destination"], download: ["operation_id", "paths", "destination"],
  transfer_status: ["operation_id", "offset"], transfer_cancel: ["operation_id"],
};
export const fsOp = z.strictObject({
  session_id: id,
  operation: z.enum(["list", "read_lines", "tail", "grep", "stat", "sha256", "patch", "rollback",
    "upload", "download", "transfer_status", "transfer_cancel"]),
  path: path.optional(), operation_id: id.optional(),
  start_line: line.optional(), end_line: line.optional(), limit: line.optional(), lines: line.max(1000).optional(),
  pattern: text.optional(), regex: z.boolean().optional(), case_sensitive: z.boolean().optional(),
  max_matches: line.max(200).optional(), target: text.optional(),
  replacement: z.string().max(32768).refine((s) => !s.includes("\0")).optional(),
  patch: text.optional(), dry_run: z.boolean().optional(), backup_path: path.optional(),
  expected_sha256: z.string().regex(/^[a-f\d]{64}$/i).optional(),
  paths: z.array(path).min(1).max(256).optional(), destination: path.optional(),
  request_id: z.int().min(1).max(4294967295).optional(), offset: z.int().nonnegative().optional(),
}).refine((p) => {
  const { session_id, operation, ...fields } = p;
  if (Object.keys(fields).some((k) => !fsFields[operation].includes(k))) return false;
  switch (operation) {
    case "list": return true;
    case "upload": case "download": return !!(p.operation_id && p.paths && p.destination);
    case "transfer_status": case "transfer_cancel": return !!p.operation_id;
    case "rollback": return !!(p.operation_id && p.path && p.backup_path);
    case "patch": return !!(p.operation_id && p.path && p.target) &&
      (p.replacement !== undefined) !== (p.patch !== undefined);
    case "grep": return !!(p.path && p.pattern) && (!p.limit || (!p.max_matches && p.limit <= 200));
    case "tail": return !!p.path && (!p.limit || (!p.lines && p.limit <= 1000));
    case "read_lines": {
      const start = p.start_line ?? 1;
      const end = p.end_line ?? start + (p.limit ?? 1) - 1;
      return !!p.path && !(p.end_line && p.limit) && end >= start && end < start + 500 && end <= 2147483647;
    }
    default: return !!p.path;
  }
});
export const tunnelOp = z.strictObject({
  session_id: id, operation: z.enum(["open_forward", "open_socks5", "close", "list"]),
  target_host: hostname.optional(), target_port: port.optional(),
  local_port: z.int().min(0).max(65535).optional(), tunnel_id: id.optional(), auto_wake: z.boolean().optional(),
}).refine((p) => {
  if (p.operation === "open_forward") return !!(p.target_host && p.target_port);
  if (p.target_host || p.target_port) return false;
  if (p.operation === "open_socks5") return true;
  return p.local_port === undefined && p.auto_wake === undefined && !!p.tunnel_id === (p.operation === "close");
});
export const vpnHealth = z.strictObject({
  session_id: id, auto_wake: z.boolean().optional(), process_name: path.optional(),
  check_route_cidr: z.string().max(64).regex(/^[0-9a-fA-F:.]+\/\d{1,3}$/).optional(),
  probe_host: hostname.optional(), probe_port: port.optional(),
});
export const browserOp = z.strictObject({
  session_id: id, operation: z.enum(["tabs", "snapshot", "click", "fill", "evaluate", "console", "network"]),
  tab_id: id.optional(), target_id: id.optional(), port: port.optional(),
  selector: text.optional(), value: z.string().max(16384).optional(),
  expression: text.optional(), limit: z.int().positive().max(1024).optional(),
}).refine((p) => {
  if (p.tab_id && p.target_id) return false;
  switch (p.operation) {
    case "click": return !!p.selector;
    case "fill": return !!p.selector && p.value !== undefined;
    case "evaluate": return !!p.expression;
    default: return true;
  }
});

export type Definition = {
  name: string;
  schema: z.ZodType;
  description: string;
  ui?: boolean;
  app?: boolean;
  readOnly?: boolean;
  destructive?: boolean;
  listing?: Tool["inputSchema"];
  run: (p: Data, ctx: ServerContext) => Promise<CallToolResult>;
};

// Discovery summarizes nested unions once. Calls always parse the original strict schema.
export function inputSchema(schema: z.ZodType, slim = false): Tool["inputSchema"] {
  const result = z.toJSONSchema(schema, {
    io: "input",
    override({ zodSchema, jsonSchema }) {
      // The full catalog repeats these constraints across 37 tools.
      // Only trim discovery metadata. Every call still parses the original schema.
      if (slim) {
        delete jsonSchema.default;
        if (jsonSchema.enum) delete jsonSchema.type;
        // Describe repeated point objects once, as for screenshot regions.
        if (jsonSchema.properties?.display_index && jsonSchema.properties.x && jsonSchema.properties.y) {
          delete jsonSchema.properties;
          delete jsonSchema.required;
          jsonSchema.description = "Point {display_index,x,y}.";
        }
        delete jsonSchema.additionalProperties;
        delete jsonSchema.exclusiveMinimum;
        delete jsonSchema.minItems;
        delete jsonSchema.maxItems;
      }
      if (slim || jsonSchema.minimum === 0) delete jsonSchema.minimum;
      if (slim || jsonSchema.maximum === Number.MAX_SAFE_INTEGER || jsonSchema.maximum === 2147483647)
        delete jsonSchema.maximum;
      if (jsonSchema.minLength === 1) delete jsonSchema.minLength;
      delete jsonSchema.pattern;
      delete jsonSchema.maxLength;
      if (zodSchema === screenshot.shape.region.unwrap()) {
        delete jsonSchema.properties;
        delete jsonSchema.required;
        delete jsonSchema.additionalProperties;
        jsonSchema.description = "Pixel rectangle {x,y,width,height}.";
      }
      const desktopAction = zodSchema instanceof z.ZodDiscriminatedUnion && zodSchema.def.discriminator === "operation";
      if (zodSchema === action || zodSchema === actionWait || desktopAction) {
        const description = zodSchema === action
          ? "type move/click/double_click/mouse_down/mouse_up(x,y,button?), scroll(x,y,direction,ticks?), drag(path:[{x,y}]), key_press/key_down/key_up(key), hotkey(keys), semantic_hotkey(action), type_text(text), sequence(actions[1..8],interval_ms?). Uppercase keys. No holds/nesting in sequences."
          : zodSchema === actionWait
          ? "condition changed/stable(observation_id,stable_ms) or ui(text/role,pid), timeout_ms<=5000."
          : "operation: activate/press/focus/set_value(snapshot_id,element_id; set_value needs value), launch(application), open_url(url: HTTP/S).";
        for (const key of Object.keys(jsonSchema)) delete jsonSchema[key];
        Object.assign(jsonSchema, { type: "object", description });
      }
    },
  }) as Tool["inputSchema"];
  delete result.$schema;
  // Keep legacy aliases callable without advertising two names per argument.
  if (slim && result.properties) {
    if (schema === browserOp) delete result.properties.tab_id;
    if (schema === fsOp) delete result.properties.patch;
  }
  return result;
}

type Route = string | [string, Data] | Definition;
export function compactTools(
  full: Map<string, Definition>, sessions: Sessions, output: (data: Data) => CallToolResult,
): Definition[] {
  const get = (name: string) => {
    const target = full.get("crossdesk_" + name);
    if (!target || target.app) throw new Failure("UNKNOWN_TOOL");
    return target;
  };
  // Flatten the common fields for discovery, then dispatch to exactly one full validator.
  function group(name: string, description: string, routes: Record<string, Route>, sessionRequired = true): Definition {
    const schema = z.looseObject({ operation: z.enum(Object.keys(routes)) });
    const listing = inputSchema(schema, true);
    listing.additionalProperties = false;
    if (sessionRequired) listing.required = ["operation", "session_id"];
    const targetOf = (route: Route) => typeof route === "string" ? get(route)
      : Array.isArray(route) ? get(route[0]) : route;
    const targets = Object.values(routes).map(targetOf);
    for (const target of new Set(targets)) {
      const { operation, ...fields } = inputSchema(target.schema, true).properties ?? {};
      for (const [key, field] of Object.entries(fields)) {
        const previous = listing.properties![key] as Data | undefined;
        const next = field as Data;
        // The same field can have different meanings across operations.
        if (previous?.enum && next.enum) next.enum = [...new Set([...previous.enum, ...next.enum])];
        if (previous?.description && next.description)
          next.description = previous.description + " OR " + next.description;
        delete next.default;
        listing.properties![key] = next;
      }
    }
    return {
      name, description, schema, listing,
      ui: targets.some((t) => t.ui), readOnly: targets.every((t) => t.readOnly),
      destructive: targets.some((t) => t.destructive),
      async run({ operation, ...args }, ctx) {
        const route = routes[operation]!;
        const target = targetOf(route);
        const params = Array.isArray(route) ? { ...args, ...route[1] } : args;
        return target.run(parse(target.schema, params) as Data, ctx);
      },
    };
  }

  // Only fall back to a settings request for an existing session or a
  // peer that did not report the requested mode during the handshake.
  async function setVideo(result: CallToolResult, ctx: ServerContext) {
    const data = result.structuredContent as Data;
    const view = sessions.views.get(data.view_id);
    const video_mode = view?.pendingVideo;
    if (!view || !video_mode || !data.session_id ||
        !["ready", "session_available"].includes(data.state)) return result;
    delete view.pendingVideo;
    if (video_mode === data.video_mode || (video_mode === "live" && data.state === "ready" && !data.video_mode)) return result;
    try {
      data.video_settings = await sessions.videoSettings({ session_id: data.session_id, video_mode }, ctx.mcpReq.signal);
    } catch (error) {
      // A preview error must never hide a live session or prompt reconnection.
      data.video_error = failure(error);
    }
    return { ...result, ...output(data) };
  }
  const connect: Definition = {
    name: "remote_connect", ui: true,
    description: "Open panel or connect saved device_alias with route options. Open browser_launch_url now. Never ask for passwords.",
    schema: z.strictObject({
      operation: z.enum(["open", "connect"]).optional(), device_alias: alias.optional(),
      mode: mode.optional(), display_index: z.int().min(0).max(63).optional(),
      ...connectionOptions.shape,
    }),
    async run({ operation, video_mode, ...args }, ctx) {
      const selected = operation ?? (args.device_alias ? "connect" : "open");
      const target = get(selected);
      if (selected === "connect" && video_mode) args.video_mode = video_mode;
      const result = await target.run(parse(target.schema, args) as Data, ctx);
      if (video_mode) {
        const view = sessions.view((result.structuredContent as Data).view_id);
        view.pendingVideo = video_mode;
        return setVideo(result, ctx);
      }
      return result;
    },
  };
  const status = group("remote_status", "Filter tags/permissions. get_session(session_id or view_id) reports control_ready, video_ready, video_mode, route_policy, lan_hint and active_route.", {
    list_devices: "list_devices", list_sessions: "list_sessions",
    get_session: {
      ...get("get_session"), readOnly: false,
      run: async (p, ctx) => setVideo(await get("get_session").run(p, ctx), ctx),
    },
    system_status: "system_status", vpn_health: "vpn_health",
  }, false);
  const handoff = group("remote_handoff", "Pause/resume agent control. Only the user panel can resume a human pause. take_over gives a ready viewer control. Renew browser via view_id.", {
    set_control: "set_control", set_recovery: "set_recovery", pause: ["set_control", { enabled: false }],
    resume: ["set_control", { enabled: true }], open_browser: "open_browser",
    take_over: {
      name: "take_over", description: "Transfer to the viewer",
      schema: z.strictObject({ session_id: id, view_id: id.optional() }),
      async run({ session_id, view_id }) {
        const view = [...sessions.views.values()].find((v) => v.session === session_id &&
          (!view_id || view_id === v.id) && v.ready && (v.panel === "apps" || v.panel === "browser"));
        if (!view) throw new Failure("NOT_READY");
        return output(await sessions.viewerControl(view, "take_over"));
      },
    },
  }, false);
  return [
    connect,
    { ...get("disconnect"), name: "remote_disconnect" },
    status,
    group("remote_capture", "Screenshot wakes paused/ai_throttle video on demand. after_frame_id needs generation. Tree by pid or snapshot_id + element_id.", {
      screenshot: "screenshot", windows: ["desktop", { operation: "windows" }], tree: ["desktop", { operation: "tree" }],
      clipboard_get: "clipboard_get", audio_capture: "audio_capture",
    }),
    group("remote_act", "action/unlock need operation_id and fresh observation_id. desktop_action and clipboard_set need operation_id. wait uses changed/stable, wait_ui present/absent. Never replay uncertain input.", {
      desktop_action: "desktop_action", action: "action", wait: "wait", wait_ui: "wait_ui",
      clipboard_set: "clipboard_set", unlock: "unlock", release_inputs: "release_inputs",
      video_settings: "video_settings", select_display: "select_display",
    }),
    group("remote_exec", "Use one operation_id per command, then poll, read output or cancel by ID.", {
      run: "exec", status: ["exec_status", { operation: "status" }],
      output: ["exec_status", { operation: "output" }], cancel: ["exec_status", { operation: "cancel" }],
    }),
    { ...get("fs"), name: "remote_fs" },
    group("remote_tunnel", get("tunnel").description, {
      open_forward: ["tunnel", { operation: "open_forward" }], open_socks5: ["tunnel", { operation: "open_socks5" }],
      close: ["tunnel", { operation: "close" }], list: ["tunnel", { operation: "list" }], vpn_health: "vpn_health",
    }),
    { ...get("browser"), name: "remote_browser" },
    handoff,
  ];
}
