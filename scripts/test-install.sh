#!/usr/bin/env bash
# Offline smoke/regression tests. Never invoke the real service managers.
set -euo pipefail
umask 077
cd "$(dirname "$0")/.."
bash -n scripts/install.sh
bash -n scripts/test-install.sh
echo 'PASS Bash syntax'
root=$(mktemp -d "${TMPDIR:-/tmp}/crossdesk-test.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
export HOME="$root/home & space" TMPDIR="$root" COPYFILE_DISABLE=1
unset CROSSDESK_MIRROR GITHUB_PROXY
export npm_config_offline=true
release="$root/release assets"
fixture=$root/fixture
bin=$HOME/.local/bin
config=$HOME/.crossdesk-agent
pkg=$HOME/.local/share/crossdesk-mcp
mkdir -p "$release" "$fixture" "$HOME" "$root/tools"
case $(uname -s) in Darwin) os=darwin ;; Linux) os=linux ;; *) exit 1 ;; esac
case $(uname -m) in arm64|aarch64) arch=arm64 ;; x86_64|amd64) arch=x64 ;; *) exit 1 ;; esac
target=$os-$arch
mcp=crossdesk-mcp-$target-0.2.0.tgz
args=(--role all --base-url "file://$release" --server signal.example.org --allow-diag --allow-tunnel
      --allowlist 192.0.2.10:443 --virtual-hosts app.example.local=192.0.2.10)
fail() { echo "FAIL: $*" >&2; exit 1; }
expect_failure() {
  local reason=$1
  shift
  if scripts/install.sh "$@" > "$root/error" 2>&1; then fail "expected failure: $reason"; fi
  grep -qF "$reason" "$root/error" || fail "missing diagnostic: $reason"
}
checksums() (
  cd "$release"
  if command -v sha256sum >/dev/null; then sha256sum ./*.tar.gz ./*.tgz
  else shasum -a 256 ./*.tar.gz ./*.tgz; fi | sed 's|  \./|  |' > SHA256SUMS.txt
)
pack() (
  cd "$fixture"
  mkdir -p "package/native/$target/bin" package/dist
  for name in crossdesk-agent crossdesk-cli; do
    printf '#!/bin/sh\necho %s\n' "$1" > "$name"
    tar -czf "$release/$name-$target.tar.gz" "$name"
  done
  cp crossdesk-cli "package/native/$target/bin/"
  printf '{"name":"crossdesk-mcp","version":"0.2.0","dependencies":{}}\n' > package/package.json
  printf 'console.log("%s", ...process.argv.slice(2))\n' "$1" > package/dist/main.js
  tar -czf "$release/$mcp" package
  checksums
)
# An accidental dependency fetch must fail even when npm's cache is warm.
printf '#!/bin/sh\nexit 90\n' > "$root/tools/npm"
chmod +x "$root/tools/npm"
export PATH="$root/tools:$PATH"
pack first
scripts/install.sh "${args[@]}" --dry-run > "$root/plan"
[[ ! -e $bin && ! -e $config && ! -e $pkg ]] || fail 'dry run wrote files'
expect_failure 'requires --allowlist' --server signal.example.org --allow-tunnel --dry-run
echo 'PASS dry run and permission defaults'
printf 'tamper' >> "$release/$mcp"
expect_failure 'SHA-256 mismatch' "${args[@]}"
[[ ! -e $bin && ! -e $config && ! -e $pkg ]] || fail 'published before verifying all assets'
pack first
cp "$release/SHA256SUMS.txt" "$root/sums"
cat "$root/sums" >> "$release/SHA256SUMS.txt"
expect_failure 'ambiguous SHA-256' "${args[@]}"
echo 'PASS corrupted archive and duplicate checksum rejected'

ln -s "$root/elsewhere" "$fixture/package/link"
tar -czf "$release/$mcp" -C "$fixture" package
checksums
expect_failure 'Unsafe entry' --role mcp --base-url "file://$release"
unlink "$fixture/package/link"
echo 'PASS linked archive rejected'

pack first
scripts/install.sh "${args[@]}" > "$root/log" 2>&1 || fail 'fresh installation'
for name in crossdesk-agent crossdesk-cli crossdesk-mcp; do
  [[ -x $bin/$name && $("$bin/$name") == first ]] || fail "$name not runnable"
done
[[ $("$bin/crossdesk-mcp" serve --stdio 'with space') == 'first serve --stdio with space' ]] || fail 'MCP arguments'
[[ -x $pkg/native/$target/bin/crossdesk-cli ]] || fail 'missing native executable'
node - "$config" "$root/log" "$bin" <<'JS'
const fs = require("node:fs"), assert = require("node:assert/strict");
const [dir, log, bin] = process.argv.slice(2);
const mode = name => fs.statSync(dir + "/" + name).mode & 0o777;
assert.equal(mode("state"), 0o700);
assert.equal(mode("agent.pw"), 0o600);
const value = fs.readFileSync(dir + "/agent.pw", "utf8");
const output = fs.readFileSync(log, "utf8");
if (!/^[a-zA-Z0-9]{6}$/.test(value) || output.includes(value)) throw Error("Invalid or leaked password");
const raw = fs.readFileSync(dir + "/agent.json", "utf8");
if (raw.includes(value)) throw Error("Password in JSON");
assert.deepEqual(JSON.parse(raw), {
  server:"signal.example.org", port:443, turn_mode:"tcp", allow_diag:true, allow_tunnel:true,
  allowlist:["192.0.2.10:443"], virtual_hosts:{"app.example.local":"192.0.2.10"},
  allow_browser:false, allow_exec:false, cdp_port:9222, fs_roots:[], fs_write_roots:[]
});
assert.ok(output.includes("[mcp_servers.crossdesk]"));
const ag = JSON.parse(output.slice(output.indexOf("{\n  \"mcpServers\"")));
assert.equal(ag.mcpServers.crossdesk.command,bin + "/crossdesk-mcp");
JS
echo 'PASS fresh install, permissions, password secrecy, JSON, MCP wrapper and snippets'

printf '\n' >> "$config/agent.json"
printf '{}\n' > "$config/state/identity.json"
cp "$config/agent.pw" "$config/agent.json" "$config/state/identity.json" "$root/"
pack second
mkdir -p "$fixture/package/node_modules/bundled"
printf '{"dependencies":{"bundled":"1"}}' > "$fixture/package/package.json"
tar -czf "$release/$mcp" -C "$fixture" package
checksums
CROSSDESK_MIRROR="file://$release" scripts/install.sh --version latest --role all > "$root/log" 2>&1
for name in crossdesk-agent crossdesk-cli crossdesk-mcp; do
  [[ $("$bin/$name") == second ]] || fail "$name upgrade"
done
cmp -s "$root/agent.json" "$config/agent.json" || fail 'config changed on upgrade'
cmp -s "$root/agent.pw" "$config/agent.pw" || fail 'password changed on upgrade'
cmp -s "$root/identity.json" "$config/state/identity.json" || fail 'identity changed on upgrade'
if grep -Fq -f "$config/agent.pw" "$root/log"; then fail 'upgrade password leak'; fi
echo 'PASS offline upgrade preserves credentials, identity and config and updates binaries'

# Exercise the non-bundled branch with a local npm stand-in. No registry access.
cat > "$root/tools/npm" <<'STUB'
#!/bin/bash
set -eu
[[ $* == 'install --omit=dev --no-audit --no-fund --ignore-scripts' ]]
mkdir node_modules
touch node_modules/installed
STUB
tar -czf "$release/$mcp" -C "$fixture" package/dist package/package.json package/native
checksums
GITHUB_PROXY="file://$release" scripts/install.sh --role mcp > "$root/log" 2>&1
[[ -f $pkg/node_modules/installed ]] || fail 'missing dependency installation'
echo 'PASS non-bundled MCP dependency installation arguments'

opts=(--base-url "file://$release" --force-config --server signal.example.org)
printf 'invalid\n' > "$root/bad"
expect_failure 'six ASCII' "${opts[@]}" --password-file "$root/bad"
node -e 'const fs=require("fs");const v=fs.readFileSync(process.argv[1],"utf8");process.stdout.write(v.replace(/^./,v[0]==="A"?"B":"A"))' "$root/agent.pw" > "$root/other"
expect_failure 'existing identity' "${opts[@]}" --password-file "$root/other"
scripts/install.sh "${opts[@]}" --port 8443 --turn-mode udp --allow-exec --allow-browser --cdp-port 9333 \
  --password-file "$root/agent.pw" --fs-roots '/a "quote",/b' --fs-write-roots '/c\d' > "$root/log" 2>&1
node - "$config/agent.json" <<'JS'
const c=require(process.argv[2]), assert=require("node:assert/strict");
assert.deepEqual(c.fs_roots, ['/a "quote"', '/b']);
assert.deepEqual(c.fs_write_roots, ['/c\\d']);
assert.ok(c.allow_browser && c.allow_exec && !c.allow_diag && !c.allow_tunnel);
assert.equal(c.port,8443); assert.equal(c.turn_mode,"udp"); assert.equal(c.cdp_port,9333);
JS
cmp -s "$root/identity.json" "$config/state/identity.json" || fail 'identity changed'
if grep -Fq -f "$config/agent.pw" "$root/log"; then fail 'imported password leak'; fi
echo 'PASS forced config, escaped paths, password validation and identity protection'

# No literal network endpoints except the public release origin. Fail without
# echoing a potential credential into CI logs.
node - scripts/install.sh scripts/install.ps1 <<'JS'
const fs=require("node:fs");
const patterns=[
  /\b(?:\d{1,3}\.){3}\d{1,3}\b|\[(?:[a-f0-9]*:){2,}[a-f0-9]*\]/i,
  /https?:\/\/[a-z0-9]|\b[\w-]+(?:\.[\w-]+)*\.(?:internal|local|lan|corp|private|home|cn|net|org|com|site|io|dev|cloud|xyz|app)\b/i,
  /(?:password|passwd|secret|token|api[_-]?key)\s*[:=]\s*(?!Read-AgentPassword\b|New-AgentPassword\b)["']?[a-z0-9_+/-]{5,}|--password\s|["']password["']\s*:/i,
  /gh[pousr]_[a-zA-Z0-9]{20,}|github_pat_|BEGIN [A-Z ]*PRIVATE KEY|Bearer\s+[\w.-]+/i
];
for (const sample of ["signal.example.org","192.0.2.10","password="+"X".repeat(6),"token="+"Z".repeat(20)]) {
  if (!patterns.some(r=>r.test(sample))) throw Error("Secret scan self-test failed");
}
for (const file of process.argv.slice(2)) {
  const lines=fs.readFileSync(file,"utf8").replaceAll("https://github.com/","").replaceAll("System.IO.Compression.FileSystem","").split("\n");
  lines.forEach((s,i)=>{ if(patterns.some(r=>r.test(s))) throw Error("Check literal in "+file+":"+(i+1)); });
}
JS
echo 'PASS installer secret scan'
echo 'All offline installer tests passed.'
