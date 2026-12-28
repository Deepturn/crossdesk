#!/usr/bin/env bash
# Bash 3.2+ (including macOS). Trust only release sources you control or trust:
# SHA256SUMS detects corruption, not replacement of the manifest itself.
set -euo pipefail
umask 077
export LC_ALL=C
unset CDPATH TAR_OPTIONS
die() { printf 'crossdesk: %s\n' "$*" >&2; exit 1; }
usage() {
  cat <<'HELP'
Usage: install.sh [--role agent|cli|mcp|all] [options]
  --version TAG|latest          Default ai-v0.2.0-20261228
  --repo OWNER/NAME             Default Deepturn/crossdesk
  --base-url URL                HTTPS or file:/// release directory. Overrides
                                CROSSDESK_MIRROR, then GITHUB_PROXY (URL prefix)
  --install-dir PATH            Default ~/.local/bin
  --config-dir PATH             Default ~/.crossdesk-agent
  --state-dir PATH              Default CONFIG_DIR/state
  --server HOST                 Required to write a new agent configuration
  --port PORT                   Default 443
  --turn-mode auto|udp|tcp      Default tcp
  --allow-diag                  Enable diagnostics
  --allow-tunnel --allowlist CSV
  --virtual-hosts HOST=IP,...   Local tunnel translations
  --allow-exec                  Permit arbitrary commands as the agent user
  --allow-browser [--cdp-port PORT]
  --fs-roots CSV --fs-write-roots CSV    Absolute directories
  --password-file PATH          Import six ASCII letters/digits into agent.pw
  --force-config                Replace agent.json and re-import if supplied
  --service                     Start a LaunchAgent or systemd service
                                (system unit as root, user unit otherwise)
  --dry-run                     Show plan without downloading or writing
  --help
Use a dedicated unprivileged account. Keep agent.pw with the device identity.
MCP requires Node.js >=22 and npm for non-bundled dependencies.
HELP
}

role=agent version=ai-v0.2.0-20261228 repo=Deepturn/crossdesk base=
bin=$HOME/.local/bin config=$HOME/.crossdesk-agent state='' source_pw=''
server='' port=443 turn=tcp cdp=9222 rules='' hosts='' roots='' writes=''
diag=false tunnel=false allow_exec=false browser=false
force=false service=false dry=false
while (($#)); do
  case $1 in
    --help) usage; exit 0 ;;
    --allow-diag) diag=true ;;
    --allow-tunnel) tunnel=true ;;
    --allow-exec) allow_exec=true ;;
    --allow-browser) browser=true ;;
    --force-config) force=true ;;
    --service) service=true ;;
    --dry-run) dry=true ;;
    *)
      [[ -n ${2-} && $2 != --* && $2 != *[[:cntrl:]]* ]] || die "Invalid or missing value for $1"
      case $1 in
        --role) role=$2 ;;
        --version) version=$2 ;;
        --repo) repo=$2 ;;
        --base-url) base=$2 ;;
        --install-dir) bin=$2 ;;
        --config-dir) config=$2 ;;
        --state-dir) state=$2 ;;
        --server) server=$2 ;;
        --port) port=$2 ;;
        --turn-mode) turn=$2 ;;
        --allowlist) rules=$2 ;;
        --virtual-hosts) hosts=$2 ;;
        --cdp-port) cdp=$2 ;;
        --fs-roots) roots=$2 ;;
        --fs-write-roots) writes=$2 ;;
        --password-file) source_pw=$2 ;;
        *) die "Unknown option: $1" ;;
      esac
      shift ;;
  esac
  shift
done

absolute() { case $1 in /*) printf '%s' "${1%/}" ;; *) printf '%s' "$PWD/${1%/}" ;; esac; }
bin=$(absolute "$bin")
config=$(absolute "$config")
state=$(absolute "${state:-$config/state}")
[[ -n $bin && -n $config && -n $state && $config != "$HOME" && $state != "$HOME" ]] || die 'Use dedicated directories'
json=$config/agent.json pw=$config/agent.pw
share=$HOME/.local/share mcp=$HOME/.local/share/crossdesk-mcp
case $role in agent|cli|mcp|all) ;; *) die 'Invalid role' ;; esac
case $turn in auto|udp|tcp) ;; *) die 'Invalid TURN mode' ;; esac
case $(uname -s) in Darwin) os=darwin ;; Linux) os=linux ;; *) die 'Unsupported OS' ;; esac
case $(uname -m) in arm64|aarch64) arch=arm64 ;; x86_64|amd64) arch=x64 ;; *) die 'Unsupported CPU' ;; esac
target=$os-$arch
[[ $repo =~ ^[A-Za-z0-9_-]+/[A-Za-z0-9_][A-Za-z0-9._-]*$ && $version =~ ^[A-Za-z0-9_][A-Za-z0-9_.+-]*$ ]] || die 'Invalid repository or tag'
base=${base:-${CROSSDESK_MIRROR:-}}
if [[ -z $base && ${GITHUB_PROXY:-} == file:///* ]]; then base=$GITHUB_PROXY; fi
if [[ -z $base ]]; then
  base=https://github.com/$repo/releases
  if [[ $version == latest ]]; then base+=/latest/download; else base+=/download/$version; fi
  if [[ -n ${GITHUB_PROXY:-} ]]; then base=${GITHUB_PROXY%/}/$base; fi
fi
base=${base%/}
case $base in https://?*|file:///*) ;; *) die 'Expected HTTPS or a local file:/// release directory' ;; esac
wants() { [[ $role == all || $role == "$1" ]]; }
valid_port() { [[ $1 =~ ^[1-9][0-9]{0,4}$ ]] && (( $1 <= 65535 )); }
# Reject control characters at argument parsing. Quote all user strings, including paths.
quote() { printf '%s' "$1" | sed 's/\\/\\\\/g;s/"/\\"/g;s/^/"/;s/$/"/'; }
csv_json() {
  local kind=$1 list=$2 item key val sep='' seen=,
  local -a items
  [[ $list != *, ]] || die "Empty $kind entry"
  IFS=, read -r -a items <<< "$list"
  if [[ $kind == hosts ]]; then printf '{'; else printf '['; fi
  if [[ -n $list ]]; then
    for item in "${items[@]}"; do
      item=$(printf '%s' "$item" | sed 's/^ *//;s/ *$//')
      [[ -n $item ]] || die "Empty $kind entry"
      printf '%s' "$sep"
      case $kind in
        hosts)
          key=${item%%=*} val=${item#*=}
          [[ $item == *=* && $key =~ ^[a-zA-Z0-9.-]+$ && $val =~ ^[0-9a-fA-F:.]+$ ]] || die 'Expected host=ip'
          key=$(printf '%s' "$key" | tr '[:upper:]' '[:lower:]')
          [[ $seen != *",$key,"* ]] || die 'Duplicate virtual host'
          seen+=$key,
          quote "$key"; printf ':'; quote "$val" ;;
        rules)
          if [[ $item != ?*:* ]] || { [[ ${item##*:} != '*' ]] && ! valid_port "${item##*:}"; }; then
            die 'Expected host:port'
          fi
          quote "$item" ;;
        roots)
          [[ $item == /?* && $item/ != */../* && $item =~ [^/.] ]] || die 'Expected an absolute non-root directory'
          quote "$item" ;;
      esac
      sep=,
    done
  fi
  if [[ $kind == hosts ]]; then printf '}'; else printf ']'; fi
}

new_config=false
if wants agent; then
  if ! valid_port "$port" || ! valid_port "$cdp"; then die 'Invalid port'; fi
  if $force || [[ ! -f $json ]]; then
    new_config=true
    [[ -n $server && ${#server} -lt 256 && $server != *[@/[:space:]]* ]] || die 'Provide --server HOST to create agent.json'
    if $tunnel && [[ -z $rules ]]; then die '--allow-tunnel requires --allowlist'; fi
    rules=$(csv_json rules "$rules")
    hosts=$(csv_json hosts "$hosts")
    roots=$(csv_json roots "$roots")
    writes=$(csv_json roots "$writes")
  fi
  if [[ -n $source_pw && ! -f $source_pw ]]; then die 'Password file not found'; fi
elif $service; then die '--service requires agent or all'; fi

assets=()
if wants agent; then assets+=("crossdesk-agent-$target.tar.gz"); fi
if wants cli; then assets+=("crossdesk-cli-$target.tar.gz"); fi
if wants mcp; then assets+=("crossdesk-mcp-$target-0.2.0.tgz"); fi
if $dry; then
  printf 'Would verify and install into %s: %s\n' "$bin" "${assets[*]}"
  if wants agent; then printf 'Config %s (write=%s), state %s, service=%s\n' "$json" "$new_config" "$state" "$service"; fi
  exit 0
fi
if wants mcp; then
  node=$(type -P node || true)
  [[ $node == /* ]] || die 'MCP requires Node.js >= 22'
  "$node" -e 'process.exit(Number(process.versions.node.split(".")[0]) >= 22 ? 0 : 1)' || die 'MCP requires Node.js >= 22'
fi
if command -v sha256sum >/dev/null; then hash=(sha256sum); else hash=(shasum -a 256); fi
tmp=$(mktemp -d "${TMPDIR:-/tmp}/crossdesk.XXXXXXXX")
stage='' bundle='' private=''
cleanup() {
  rm -rf -- "$tmp"
  if [[ -n $stage ]]; then rm -rf -- "$stage"; fi
  if [[ -n $bundle ]]; then rm -rf -- "$bundle"; fi
  if [[ -n $private ]]; then rm -rf -- "$private"; fi
}
trap cleanup EXIT
trap 'exit 1' INT TERM HUP
fetch() {
  case $base in
    file://*)
      if [[ -d ${base#file://} ]]; then cp "${base#file://}/$1" "$tmp/$1"
      else curl -q -fsS --proto '=file' -o "$tmp/$1" "$base/$1"; fi ;;
    *) curl -q -fsSL --proto '=https' --proto-redir '=https' --retry 3 --connect-timeout 20 --max-time 600 -o "$tmp/$1" "$base/$1" ;;
  esac
}
fetch SHA256SUMS.txt
for asset in "${assets[@]}"; do
  expected=$(awk -v name="$asset" '
    { sub(/\r$/, ""); sub(/^\*/, "", $2) }
    NF == 2 && $2 == name { n++; digest=tolower($1) }
    END { if (n != 1 || length(digest)!=64 || digest ~ /[^0-9a-f]/) exit 1; print digest }
  ' "$tmp/SHA256SUMS.txt") || die "Missing or ambiguous SHA-256 for $asset"
  fetch "$asset"
  actual=$("${hash[@]}" < "$tmp/$asset")
  [[ ${actual%% *} == "$expected" ]] || die "SHA-256 mismatch for $asset"
done

# Only unpack regular files and directories, never links or escaping paths.
unpack() {
  local archive=$tmp/$1
  tar -tzf "$archive" | awk -v root="$2" '
    { sub(/^\.\//, "") }
    /^\// || /(^|\/)\.\.(\/|$)/ || /\\/ { exit 1 }
    root == "package" && $0 !~ /^package(\/|$)/ { exit 1 }
    root != "package" && $0 != root && $0 != "" { exit 1 }
  ' || die "Unexpected path in $1"
  tar -tvzf "$archive" | awk '!/^[-d]/ { exit 1 }' || die "Unsafe entry in $1"
  tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$3"
}
dequarantine() {
  if [[ $os == darwin ]]; then xattr -d com.apple.quarantine "$1" 2>/dev/null || true; fi
}
mkdir -p "$bin"
stage=$(mktemp -d "$bin/.crossdesk.XXXXXXXX")
for component in agent cli; do
  if wants "$component"; then
    name=crossdesk-$component
    unpack "$name-$target.tar.gz" "$name" "$stage"
    [[ -s $stage/$name && -f $stage/$name && ! -d $bin/$name ]] || die "Invalid $name"
    chmod 755 "$stage/$name"
    dequarantine "$stage/$name"
  fi
done
if wants mcp; then
  mkdir -p "$share"
  bundle=$(mktemp -d "$share/.crossdesk.XXXXXXXX")
  unpack "crossdesk-mcp-$target-0.2.0.tgz" package "$bundle"
  pkg=$bundle/package
  [[ -f $pkg/dist/main.js && -f $pkg/package.json && -d $pkg/native ]] || die 'Incomplete MCP package'
  if [[ -L $mcp || ( -e $mcp && ! -f $mcp/dist/main.js ) || -d $bin/crossdesk-mcp ]]; then die 'Unexpected MCP destination'; fi
  deps=$("$node" -e 'const fs=require("node:fs"); console.log(Object.keys(JSON.parse(fs.readFileSync(process.argv[1],"utf8")).dependencies || {}).length)' "$pkg/package.json")
  if [[ $deps != 0 && ! -d $pkg/node_modules ]]; then
    (cd "$pkg" && npm install --omit=dev --no-audit --no-fund --ignore-scripts)
  fi
  native=$pkg/native/$target/bin/crossdesk-cli
  if [[ -f $native ]]; then chmod 755 "$native"; dequarantine "$native"; fi
  dequarantine "$pkg/dist/main.js"
  printf '#!/bin/bash\nexec %q %q "$@"\n' "$node" "$mcp/dist/main.js" > "$stage/crossdesk-mcp"
  chmod 755 "$stage/crossdesk-mcp"
fi

# Check bytes, including NULs. Accept no terminator, LF, or CRLF.
check_password() {
  od -An -v -tu1 -N 9 "$1" | awk '
    { for(i=1;i<=NF;i++) bytes[++n]=$i }
    END {
      if (!(n==6 || (n==7 && bytes[7]==10) || (n==8 && bytes[7]==13 && bytes[8]==10))) exit 1
      for(i=1;i<=6;i++) if (sprintf("%c", bytes[i]) !~ /^[a-zA-Z0-9]$/) exit 1
    }' || die 'Password file must contain exactly six ASCII letters or digits'
}
generate_password() {
  # Rejection sampling avoids modulo bias. Never pass password bytes in argv.
  od -An -v -tu1 -N 64 /dev/urandom | awk '
    BEGIN { alphabet="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789" }
    { for(i=1;i<=NF && n<6;i++) if ($i<248) { printf "%s",substr(alphabet,1+$i%62,1); n++ } }
    END { if(n!=6) exit 1 }'
}
if wants agent; then
  for dir in "$config" "$state"; do
    [[ ! -L $dir ]] || die 'Refusing linked agent directory'
    mkdir -p "$dir"
    if [[ $dir -ef / || $dir -ef "$HOME" || $dir -ef /tmp || $dir -ef "$bin" ]]; then
      die 'Use dedicated agent directories'
    fi
    [[ -O $dir ]] || die 'Agent directory must be owned by the installing user'
    chmod 700 "$dir"
  done
  for file in "$pw" "$json" "$state/identity.json"; do
    [[ ! -L $file && ( ! -e $file || ( -f $file && -O $file ) ) ]] || die 'Unexpected agent file or owner'
  done
  private=$(mktemp -d "$config/.install.XXXXXXXX")
  if [[ -f $pw ]]; then chmod 600 "$pw"; fi
  if [[ -n $source_pw ]] && { $force || [[ ! -f $pw ]]; }; then
    check_password "$source_pw"
    head -c 6 "$source_pw" > "$private/agent.pw"
    if [[ -f $state/identity.json && -f $pw ]]; then
      check_password "$pw"
      head -c 6 "$pw" | cmp -s - "$private/agent.pw" || die 'Cannot change password for an existing identity'
    fi
  elif [[ ! -f $pw ]]; then
    [[ ! -e $state/identity.json ]] || die 'Existing identity requires its original --password-file'
    generate_password > "$private/agent.pw"
  else
    check_password "$pw"
  fi
  if [[ -f $private/agent.pw ]]; then check_password "$private/agent.pw"; chmod 600 "$private/agent.pw"; fi
  if $new_config; then
    cat > "$private/agent.json" <<JSON
{
  "server": $(quote "$server"),
  "port": $port,
  "turn_mode": "$turn",
  "allow_diag": $diag,
  "allow_tunnel": $tunnel,
  "allowlist": $rules,
  "virtual_hosts": $hosts,
  "allow_exec": $allow_exec,
  "allow_browser": $browser,
  "cdp_port": $cdp,
  "fs_roots": $roots,
  "fs_write_roots": $writes
}
JSON
  fi
  agent_args=("$bin/crossdesk-agent" --config "$json" --state-dir "$state" --password-file "$pw")
fi

prepare_service() {
  local arg
  if [[ $os == darwin ]]; then
    domain=gui/$(id -u)
    label=cn.crossdesk.agent
    unit=$HOME/Library/LaunchAgents/$label.plist
    mkdir -p "$HOME/Library/LaunchAgents"
    {
      printf '<plist version="1.0"><dict><key>Label</key><string>%s</string>\n' "$label"
      printf '<key>ProgramArguments</key><array>\n'
      for arg in "${agent_args[@]}"; do
        printf '%s\n' "$arg" | sed 's/\&/\&amp;/g;s/</\&lt;/g;s/>/\&gt;/g;s/^/<string>/;s|$|</string>|'
      done
      printf '</array><key>RunAtLoad</key><true/><key>KeepAlive</key><true/>\n'
      printf '<key>Umask</key><integer>63</integer></dict></plist>\n'
    } > "$tmp/service"
    plutil -lint "$tmp/service" >/dev/null
    [[ ! -L $unit && ! -d $unit ]] || die 'Unexpected service destination'
    if launchctl print "$domain/$label" >/dev/null 2>&1; then launchctl bootout "$domain/$label"; fi
  else
    label=crossdesk-agent.service
    if (( EUID == 0 )); then
      manager=(systemctl)
      units=/etc/systemd/system
      wanted=multi-user.target
    else
      manager=(systemctl --user)
      units=${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user
      wanted=default.target
    fi
    unit=$units/$label
    mkdir -p "$units"
    {
      printf '[Unit]\nDescription=CrossDesk Agent\nAfter=network-online.target\n[Service]\n'
      printf 'UMask=0077\nNoNewPrivileges=yes\nCapabilityBoundingSet=\nRestart=on-failure\nRestartSec=5\nExecStart='
      for arg in "${agent_args[@]}"; do
        quote "$arg" | sed 's/%/%%/g;s/\$/$$/g'
        printf ' '
      done
      printf '\n[Install]\nWantedBy=%s\n' "$wanted"
    } > "$tmp/service"
    [[ ! -L $unit && ! -d $unit ]] || die 'Unexpected service destination'
    if [[ -f $unit ]] || "${manager[@]}" is-active --quiet "$label"; then
      "${manager[@]}" stop "$label"
    fi
  fi
}
if $service; then prepare_service; fi

# Publish files by rename within each destination filesystem.
if wants agent; then
  for file in agent.json agent.pw; do
    if [[ -f $private/$file ]]; then mv -f "$private/$file" "$config/$file"; fi
  done
  mv -f "$stage/crossdesk-agent" "$bin/crossdesk-agent"
fi
if wants cli; then mv -f "$stage/crossdesk-cli" "$bin/crossdesk-cli"; fi
if wants mcp; then
  if [[ -d $mcp ]]; then mv "$mcp" "$bundle/previous"; fi
  if ! mv "$pkg" "$mcp"; then
    if [[ -d $bundle/previous ]]; then mv "$bundle/previous" "$mcp"; fi
    die 'Cannot publish MCP package'
  fi
  mv -f "$stage/crossdesk-mcp" "$bin/crossdesk-mcp"
fi
if $service; then
  install -m 600 "$tmp/service" "$unit"
  if [[ $os == darwin ]]; then
    launchctl enable "$domain/$label"
    launchctl bootstrap "$domain" "$unit"
  else
    "${manager[@]}" daemon-reload
    "${manager[@]}" enable --now "$label"
  fi
fi
printf 'Installed %s (%s) in %s\n' "$role" "$target" "$bin"
if wants agent && ! $service; then printf 'Run: '; printf '%q ' "${agent_args[@]}"; printf '\n'; fi
if wants mcp; then
  command_path=$(quote "$bin/crossdesk-mcp")
  cat <<SNIPPETS
Codex (config.toml)
[mcp_servers.crossdesk]
command = $command_path
args = ["serve", "--stdio", "--panel=browser", "--browser-launch=host"]
enabled = true
startup_timeout_sec = 30
tool_timeout_sec = 90

Antigravity (mcp_config.json)
{
  "mcpServers": {
    "crossdesk": {
      "command": $command_path,
      "args": ["serve", "--stdio", "--panel=browser", "--browser-launch=host"]
    }
  }
}
SNIPPETS
fi
