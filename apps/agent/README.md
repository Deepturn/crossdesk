# CrossDesk diagnostic peer

This headless peer serves read-only diagnostics over an authenticated CrossDesk
connection. It registers only `control_data` and `agent_mux`. Diagnostics are off
by default. There is no shell, file editing, TCP forwarding or browser control.
Requests for those operations fail closed.

## Build and test

From the repository root on macOS arm64, with the MiniRTC submodule initialized,
run the following commands.

```sh
xmake f -c -y -p macosx -a arm64 -m release --target_minver=13.0 \
  --CROSSDESK_BUILD_DESKTOP=n --CROSSDESK_BUILD_CLI=n --CROSSDESK_BUILD_AGENT=y --USE_CUDA=n
xmake build crossdesk-agent crossdesk_agent_runtime_test
./build/macosx/arm64/release/crossdesk_agent_runtime_test
./build/macosx/arm64/release/crossdesk-agent --help
```

The runtime requires C++17, the wire library, nlohmann/json and OpenSSL 3.
The executable also links the static MiniRTC transport and its platform
dependencies. On macOS the agent opts out of GIO's Cocoa notification provider.
Check the linked binary with `otool -L` when upgrading MiniRTC or GLib.

## Configuration

Use a dedicated unprivileged account. Select a private state directory per
signaling endpoint, owned by that account with mode 0700 on POSIX. Restrict
access to that directory with Windows ACLs on Windows. Only one process should
use a state directory. This example publishes a single reviewed diagnostic log.

```json
{
  "server": "signal.example.org",
  "port": 443,
  "turn_mode": "auto",
  "allow_diag": true,
  "diagnostic_files": {
    "service.log": "/var/log/example/public-diagnostics.log"
  },
  "vpn_profile": {
    "process_name": "example-vpn",
    "check_route_cidr": "192.0.2.0/24",
    "probe_host": "health.example.org",
    "probe_port": 443
  }
}
```

```sh
crossdesk-agent --config /etc/crossdesk/agent.json \
  --state-dir /var/lib/crossdesk-agent --password-file /etc/crossdesk/agent.password
```

CLI values override the corresponding JSON keys. Use exactly one password
source. Prefer a protected one-line password file or `--password-env VAR`.
A literal `--password` is visible in process arguments. The supplied password
protects the persisted Ed25519 private key and initializes the remote access
password on first registration. Keep it in secure storage. A different password
cannot unlock an existing identity. The agent does not rotate existing passwords.

Registration uses the desktop's device-login v1 challenge protocol. The first
login sends an empty device ID. The peer persists the assigned nine-digit ID,
encrypted private key, endpoint and pending initialization request ID in
`identity.json`. It prints `DEVICE_ID=123456789` (example) only after the server
confirms initialization. Later logins use the same device key and ID. No
fallback to an unsigned server is attempted.

The optional systemd example uses a dynamic user, a private state directory and
a systemd credential. It assumes the paths in the example and a configuration
readable by the service user without embedded secrets. It does not enable
diagnostics by itself. Building the target does not install or start a service.

## Controller contract

The control stream accepts a version 1 automation `capabilities` request.
`headless`, `agent_mux`, `fs` and `vpn_health` indicate protocol support.
`video`, `exec`, `tunnel` and `browser` are false. Check `diag` for effective
read access. The agent rejects attempts to enable unsupported modes at startup.

RPC requests use stream 0 with `id`, `method` and `params`. Responses contain
`id`, `ok` and either `result` or `error.code`. Each reliable message carries one
frame of up to 16 KiB of payload. Flag bit 0 indicates more fragments.
Requests on a peer must finish their fragments in order within 15 seconds and
512 KiB. The runtime serializes replies per peer and retries transport
backpressure with the same encoded frame.

- `exec_run` accepts only `diagnostic` mode and the exact names `hostname`,
  `whoami`, `uname` and `uptime`. Native APIs supply their results. Arguments and
  working directories are rejected. The default wait is 5000 ms. Use
  `operation_id` for deduplication within the 128-job in-memory cache.
  `exec_status`, `exec_output` and `exec_cancel` take a job ID or operation ID
  scoped to the same peer. Output reads drain stdout. Cancellation discards
  pending work or its result.
- `fs` accepts a published name in `path`. Use trusted parent directories and
  files safe for every admitted controller. Log content is returned verbatim.
  `stat`, `sha256`, `read_lines`, `tail` and `grep` are supported. Reads start at
  line 1 and cap at 500 lines. Tail reads at most 1000 lines backwards in 64 KiB
  blocks. Text is limited to 128 KiB. Grep limits each scanned line to 128 KiB
  and returns at most 200 matches with 1-based line numbers. Its bounded
  byte-oriented regex subset supports anchors, literals, dot, escapes,
  `\d`, `\s`, `?`, `*` and `+` up to 63 atoms. Case folding is ASCII only.
- `vpn_health` checks the optional local process name, an IPv4 destination's
  specific route, and a TCP connection to the configured service. The connect
  budget is 1500 ms. System DNS resolution can take longer. A request may
  repeat the local settings and cannot select other targets. An empty profile
  returns `configured=false` and performs no checks.
- Tunnel opens receive `TUNNEL_DISABLED`. `tunnel_list` returns an empty stream
  list and the requesting peer's recent denials. The JSONL audit log defaults
  to `STATE_DIR/audit.jsonl` and records time, peer, method, stream and outcome.
  It omits command arguments, file contents and request bodies.

## Desktop host

ID-based interactive desktop sessions register the reliable mux stream before
MiniRTC initialization. Only an authorized incoming controller can use it.
Viewer, direct LAN, managed frontend and unattended service sessions do not
advertise this integration. The desktop uses the existing controller transport
and dispatches mux work outside the UI task queue.

Set `CROSSDESK_AGENT_ALLOW_DIAG=1` or `true` before launching the desktop.
`CROSSDESK_AGENT_DIAGNOSTIC_FILES` and `CROSSDESK_AGENT_VPN_PROFILE` accept the
corresponding JSON objects above. Set `CROSSDESK_AGENT_AUDIT_LOG` to a writable
private JSONL path for persistent auditing. Without that path, the desktop keeps
only a bounded in-memory history.
