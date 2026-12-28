#requires -Version 5.1
<#
.SYNOPSIS
Install CrossDesk for the current Windows x64 user. Prefer a dedicated account.
.DESCRIPTION
Use -Server to create agent.json. -PasswordFile imports a one-line file into
agent.pw. Upgrades preserve both files unless -ForceConfig is specified.
-Service registers a hidden logon task. -AllowExec grants arbitrary commands.
Trust the release directory: SHA256SUMS cannot authenticate its own source.
#>
[CmdletBinding()]
param(
    [ValidateSet('agent','cli','mcp','all')][string]$Role = 'agent',
    [string]$Version = 'ai-v0.2.0-20261228',
    [string]$Repo = 'Deepturn/crossdesk',
    [string]$BaseUrl,
    [string]$InstallDir = "$env:LOCALAPPDATA\CrossDesk\bin",
    [string]$ConfigDir = "$env:LOCALAPPDATA\CrossDesk\agent",
    [string]$StateDir,
    [string]$Server,
    [ValidateRange(1,65535)][int]$Port = 443,
    [ValidateSet('auto','udp','tcp')][string]$TurnMode = 'tcp',
    [switch]$AllowDiag, [switch]$AllowTunnel,
    [string]$Allowlist, [string]$VirtualHosts,
    [switch]$AllowExec, [switch]$AllowBrowser,
    [ValidateRange(1,65535)][int]$CdpPort = 9222,
    [string]$FsRoots, [string]$FsWriteRoots,
    [string]$PasswordFile,
    [switch]$ForceConfig, [switch]$Service, [switch]$DryRun
)
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$utf8 = [Text.UTF8Encoding]::new($false)
$configuration = $null
$secret = $null
$agent = $Role -in 'all','agent'
$cli = $Role -in 'all','cli'
$mcp = $Role -in 'all','mcp'

function Get-LocalPath([string]$Path) {
    if (!$Path -or $Path -match '[\x00-\x1f";]') { throw 'Invalid path' }
    $full = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Path)
    $full = [IO.Path]::GetFullPath($full).TrimEnd('\')
    if (!$full -or $full -eq [IO.Path]::GetPathRoot($full).TrimEnd('\') -or $full -eq $HOME -or
        $full -eq $env:LOCALAPPDATA -or $full -eq $env:SystemRoot) { throw 'Use dedicated directories' }
    return $full
}
function Get-List([string]$Csv) {
    if ($Csv) {
        foreach ($value in $Csv.Split(',')) {
            $item = $value.Trim()
            if (!$item) { throw 'Empty CSV element' }
            $item
        }
    }
}
function Get-Configuration {
    if (!$Server -or $Server -match '[@/\s\x00]' -or $utf8.GetByteCount($Server) -ge 256) {
        throw 'Provide -Server HOST to create agent.json'
    }
    $rules = @(Get-List $Allowlist)
    if ($AllowTunnel -and !$rules.Count) { throw '-AllowTunnel requires -Allowlist' }
    foreach ($rule in $rules) {
        if ($rule -notmatch '^.+:(\*|[1-9][0-9]{0,4})$' -or
            ($Matches[1] -ne '*' -and [int]$Matches[1] -gt 65535)) { throw 'Expected host:port' }
    }
    $hosts = @{}
    foreach ($pair in (Get-List $VirtualHosts)) {
        $ip = $null
        if ($pair -notmatch '^([a-z0-9.-]+)=([^=]+)$' -or $hosts.ContainsKey($Matches[1]) -or
            ![Net.IPAddress]::TryParse($Matches[2], [ref]$ip)) { throw 'Expected unique host=ip mappings' }
        $hosts[$Matches[1]] = $ip.ToString()
    }
    $reads = @(Get-List $FsRoots)
    $writes = @(Get-List $FsWriteRoots)
    foreach ($path in ($reads + $writes)) {
        if ($path -notmatch '^(?:[a-z]:[\\/]|\\\\)' -or
            [IO.Path]::GetFullPath($path) -eq [IO.Path]::GetPathRoot($path)) {
            throw 'Expected an absolute non-root directory'
        }
    }
    [ordered]@{
        server = $Server; port = $Port; turn_mode = $TurnMode.ToLowerInvariant()
        allow_diag = [bool]$AllowDiag; allow_tunnel = [bool]$AllowTunnel
        allowlist = $rules; virtual_hosts = $hosts
        allow_exec = [bool]$AllowExec; allow_browser = [bool]$AllowBrowser; cdp_port = $CdpPort
        fs_roots = $reads; fs_write_roots = $writes
    } | ConvertTo-Json -Depth 5
}

function Assert-NotLink([string]$Path) {
    if ((Test-Path -LiteralPath $Path) -and
        ((Get-Item -LiteralPath $Path -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw 'Refusing reparse point in installation'
    }
}
function Protect-Path([string]$Path) {
    Assert-NotLink $Path
    $dir = [IO.Directory]::Exists($Path)
    # Removing inheritance alone leaves old explicit grants. Rebuild the DACL.
    $acl = Get-Acl -LiteralPath $Path
    $acl.SetAccessRuleProtection($true, $false)
    foreach ($entry in $acl.Access) { $acl.RemoveAccessRuleSpecific($entry) }
    $inherit = if ($dir) { 'ContainerInherit, ObjectInherit' } else { 'None' }
    $acl.AddAccessRule([Security.AccessControl.FileSystemAccessRule]::new(
        $sid, 'FullControl', $inherit, 'None', 'Allow'))
    Set-Acl -LiteralPath $Path -AclObject $acl
    $rights = if ($dir) { '(OI)(CI)F' } else { 'F' }
    & icacls.exe $Path '/inheritance:r' '/grant:r' ("*" + $sid.Value + ":" + $rights) | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Could not secure agent files' }
}
function New-PrivateDirectory([string]$Path) {
    Assert-NotLink $Path
    [void][IO.Directory]::CreateDirectory($Path)
    Protect-Path $Path
}
function Read-AgentPassword([string]$Path) {
    if ((Get-Item -LiteralPath $Path).Length -gt 8) { throw 'Invalid password file length' }
    $value = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($Path))
    if ($value -cnotmatch '\A[a-zA-Z0-9]{6}(?:\r?\n)?\z') {
        throw 'Password file must contain exactly six ASCII letters or digits'
    }
    return $value.Substring(0,6)
}
function New-AgentPassword {
    $alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
    $rng = [Security.Cryptography.RandomNumberGenerator]::Create()
    $byte = [byte[]]::new(1)
    try {
        $result = for ($i = 0; $i -lt 6; $i++) {
            do { $rng.GetBytes($byte) } while ($byte[0] -ge 248)
            $alphabet[$byte[0] % 62]
        }
        return -join $result
    } finally { $rng.Dispose() }
}
function Write-PrivateFile([string]$Path, [string]$Value) {
    $tempFile = Join-Path $ConfigDir ([IO.Path]::GetRandomFileName())
    try {
        [IO.File]::WriteAllText($tempFile, $Value, $utf8)
        Protect-Path $tempFile
        if ([IO.File]::Exists($Path)) {
            Protect-Path $Path
            [IO.File]::Replace($tempFile, $Path, [NullString]::Value)
        } else { [IO.File]::Move($tempFile, $Path) }
    } finally {
        if ([IO.File]::Exists($tempFile)) { [IO.File]::Delete($tempFile) }
    }
}

function Get-Asset([string]$Name) {
    $file = Join-Path $work $Name
    if ($BaseUrl.StartsWith('file:///')) {
        [IO.File]::Copy(([uri]"$BaseUrl/$Name").LocalPath, $file)
    } else {
        Invoke-WebRequest -UseBasicParsing -Uri "$BaseUrl/$Name" -OutFile $file -TimeoutSec 600
    }
    return $file
}
function Expand-Binary([string]$Component) {
    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $name = "crossdesk-$Component"
    $zip = [IO.Compression.ZipFile]::OpenRead((Join-Path $work "$name-win32-x64.zip"))
    try {
        $entry = $zip.GetEntry("$name.exe")
        if (!$entry -or !$entry.Length -or $zip.Entries.Count -ne 1) { throw "Unexpected $name archive layout" }
        [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, (Join-Path $work "$name.exe"))
    } finally { $zip.Dispose() }
}
function Expand-Mcp {
    $archive = Join-Path $work 'crossdesk-mcp-win32-x64-0.2.0.tgz'
    $paths = & tar.exe -tzf $archive
    if ($LASTEXITCODE -ne 0) { throw 'Cannot list MCP package' }
    foreach ($path in $paths) {
        if ($path -cnotmatch '^package(/|$)' -or $path -match '[:\\]|(^|/)\.\.(/|$)') {
            throw 'Unsafe MCP package path'
        }
    }
    $listing = & tar.exe -tvzf $archive
    if ($LASTEXITCODE -ne 0 -or ($listing -notmatch '^[-d]')) { throw 'Unsafe MCP package entry' }
    & tar.exe -xzf $archive -C $work
    if ($LASTEXITCODE -ne 0) { throw 'MCP extraction failed' }
    if (![IO.File]::Exists((Join-Path $package 'dist\main.js')) -or ![IO.Directory]::Exists((Join-Path $package 'native'))) {
        throw 'Incomplete MCP package'
    }
    $manifest = [IO.File]::ReadAllText((Join-Path $package 'package.json')) | ConvertFrom-Json
    if ($manifest.dependencies -and @($manifest.dependencies.PSObject.Properties).Count -gt 0 -and
        ![IO.Directory]::Exists((Join-Path $package 'node_modules'))) {
        Push-Location -LiteralPath $package
        try {
            & npm.cmd install --omit=dev --no-audit --no-fund --ignore-scripts
            if ($LASTEXITCODE -ne 0) { throw 'MCP dependency installation failed' }
        } finally { Pop-Location }
    }
    $launcher = '@echo off' + [Environment]::NewLine + ('"{0}" "{1}" %*' -f $node.Replace('%','%%'), $main.Replace('%','%%'))
    [IO.File]::WriteAllText((Join-Path $work 'crossdesk-mcp.cmd'), $launcher, $utf8)
}

function Stop-Agent {
    $task = Get-ScheduledTask -TaskName CrossDeskAgent -TaskPath '\' -ErrorAction SilentlyContinue
    if ($task) { Stop-ScheduledTask -InputObject $task }
    foreach ($process in (Get-Process -Name crossdesk-agent -ErrorAction SilentlyContinue)) {
        if ($process.Path -eq $exe) {
            Stop-Process -InputObject $process -Force
            if (!$process.WaitForExit(15000)) { throw 'Agent did not stop' }
        }
    }
}
function Register-Agent {
    # Pass paths as literal PowerShell strings; the password never enters argv.
    $words = foreach ($word in $agentArgs) { "'" + $word.Replace("'", "''") + "'" }
    $command = '& ' + ($words -join ' ') + '; exit $LASTEXITCODE'
    $arguments = '-NoProfile -NonInteractive -WindowStyle Hidden -Command "' + $command + '"'
    $action = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $user.Name
    $principal = New-ScheduledTaskPrincipal -UserId $user.Name -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet -Hidden -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit ([TimeSpan]::Zero)
    Register-ScheduledTask -TaskName CrossDeskAgent -Action $action -Trigger $trigger -Principal $principal -Settings $settings -Force | Out-Null
    Start-ScheduledTask -TaskName CrossDeskAgent
}
function Add-UserPath {
    $old = [Environment]::GetEnvironmentVariable('Path', 'User')
    foreach ($entry in ($old -split ';')) {
        if ([Environment]::ExpandEnvironmentVariables($entry.Trim('"')).TrimEnd('\') -eq $InstallDir) { return }
    }
    $updated = (@($old, $InstallDir) | Where-Object { $_ }) -join ';'
    [Environment]::SetEnvironmentVariable('Path', $updated, 'User')
}
function Show-Mcp {
    $cmd = ConvertTo-Json -InputObject ($node.Replace('\','/')) -Compress
    $entry = ConvertTo-Json -InputObject ($main.Replace('\','/')) -Compress
    @"
Codex (config.toml)
[mcp_servers.crossdesk]
command = $cmd
args = [$entry, "serve", "--stdio", "--panel=browser", "--browser-launch=host"]
enabled = true
startup_timeout_sec = 30
tool_timeout_sec = 90

Antigravity (mcp_config.json)
{
  "mcpServers": {
    "crossdesk": {
      "command": $cmd,
      "args": [$entry, "serve", "--stdio", "--panel=browser", "--browser-launch=host"]
    }
  }
}
"@
}

if ($Repo -notmatch '^[a-z0-9_-]+/[a-z0-9_][a-z0-9._-]*$' -or
    $Version -notmatch '^[a-z0-9_][a-z0-9_.+-]*$') { throw 'Invalid repository or tag' }
if (!$BaseUrl) { $BaseUrl = $env:CROSSDESK_MIRROR }
if (!$BaseUrl -and $env:GITHUB_PROXY -like 'file:///*') { $BaseUrl = $env:GITHUB_PROXY }
if (!$BaseUrl) {
    $suffix = if ($Version -eq 'latest') { 'latest/download' } else { "download/$Version" }
    $BaseUrl = "https://github.com/$Repo/releases/$suffix"
    if ($env:GITHUB_PROXY) { $BaseUrl = $env:GITHUB_PROXY.TrimEnd('/') + '/' + $BaseUrl }
}
$BaseUrl = $BaseUrl.TrimEnd('/')
if ($BaseUrl -cnotmatch '^(https://.+|file:///.+)$') { throw 'Expected HTTPS or a local file:/// release directory' }
if ($Service -and !$agent) { throw '-Service requires agent or all' }
$InstallDir = Get-LocalPath $InstallDir
$assets = @()
if ($agent) {
    $assets += 'crossdesk-agent-win32-x64.zip'
    $ConfigDir = Get-LocalPath $ConfigDir
    if (!$StateDir) { $StateDir = Join-Path $ConfigDir 'state' }
    $StateDir = Get-LocalPath $StateDir
    $pw = Join-Path $ConfigDir 'agent.pw'
    $json = Join-Path $ConfigDir 'agent.json'
    $identity = Join-Path $StateDir 'identity.json'
    $exe = Join-Path $InstallDir 'crossdesk-agent.exe'
    $agentArgs = @($exe, '--config', $json, '--state-dir', $StateDir, '--password-file', $pw)
    if ($ForceConfig -or ![IO.File]::Exists($json)) { $configuration = Get-Configuration }
    if ($PasswordFile) {
        $PasswordFile = Get-LocalPath $PasswordFile
        if (![IO.File]::Exists($PasswordFile)) { throw 'Password file not found' }
    }
}
if ($cli) { $assets += 'crossdesk-cli-win32-x64.zip' }
if ($mcp) {
    $assets += 'crossdesk-mcp-win32-x64-0.2.0.tgz'
    $destination = Join-Path $env:LOCALAPPDATA 'CrossDesk\crossdesk-mcp'
    $main = Join-Path $destination 'dist\main.js'
}
if ($DryRun) {
    Write-Output "Would verify and install into $InstallDir ($assets), service=$Service"
    return
}
if ($env:OS -ne 'Windows_NT' -or ($env:PROCESSOR_ARCHITECTURE -ne 'AMD64' -and
    $env:PROCESSOR_ARCHITEW6432 -ne 'AMD64')) { throw 'Windows x64 required' }
if ($mcp) {
    $node = (Get-Command node.exe -CommandType Application | Select-Object -First 1).Source
    $major = & $node -p "Number(process.versions.node.split('.')[0])"
    if ($LASTEXITCODE -ne 0 -or [int]$major -lt 22) { throw 'MCP requires Node.js >= 22' }
    Assert-NotLink $destination
    if ([IO.Directory]::Exists($destination) -and ![IO.File]::Exists($main)) { throw 'Unexpected MCP destination' }
}
$user = [Security.Principal.WindowsIdentity]::GetCurrent()
$sid = $user.User
$work = Join-Path $env:LOCALAPPDATA ('CrossDesk\.install-' + [Guid]::NewGuid().ToString('N'))
$package = Join-Path $work 'package'
$oldProtocol = [Net.ServicePointManager]::SecurityProtocol
try {
    New-PrivateDirectory $work
    if ($PSVersionTable.PSVersion.Major -lt 6) {
        [Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
    }
    $sums = [IO.File]::ReadAllLines((Get-Asset 'SHA256SUMS.txt'))
    foreach ($asset in $assets) {
        $pattern = '^([0-9a-fA-F]{64})\s+\*?' + [regex]::Escape($asset) + '$'
        $digests = @(foreach ($line in $sums) { if ($line -cmatch $pattern) { $Matches[1] } })
        if ($digests.Count -ne 1) { throw "Missing or ambiguous SHA-256 for $asset" }
        $file = Get-Asset $asset
        if ((Get-FileHash -LiteralPath $file -Algorithm SHA256).Hash -ne $digests[0]) {
            throw "SHA-256 mismatch for $asset"
        }
    }
    if ($agent) { Expand-Binary 'agent' }
    if ($cli) { Expand-Binary 'cli' }
    if ($mcp) { Expand-Mcp }

    Assert-NotLink $InstallDir
    [void][IO.Directory]::CreateDirectory($InstallDir)
    $files = @()
    if ($agent) { $files += 'crossdesk-agent.exe' }
    if ($cli) { $files += 'crossdesk-cli.exe' }
    if ($mcp) { $files += 'crossdesk-mcp.cmd' }
    foreach ($name in $files) {
        $target = Join-Path $InstallDir $name
        Assert-NotLink $target
        if ([IO.Directory]::Exists($target)) { throw 'Unexpected directory in place of executable' }
    }
    if ($agent) {
        New-PrivateDirectory $ConfigDir
        New-PrivateDirectory $StateDir
        foreach ($path in @($pw,$json,$identity)) { Assert-NotLink $path }
        $existing = [IO.File]::Exists($pw)
        if ($existing) { Protect-Path $pw }
        if ($PasswordFile -and (!$existing -or $ForceConfig)) {
            $secret = Read-AgentPassword $PasswordFile
            if ($existing -and [IO.File]::Exists($identity) -and $secret -cne (Read-AgentPassword $pw)) {
                throw 'Cannot change password for an existing identity'
            }
        } elseif (!$existing) {
            if ([IO.File]::Exists($identity)) { throw 'Existing identity requires its original -PasswordFile' }
            $secret = New-AgentPassword
        } else {
            [void](Read-AgentPassword $pw)
        }
        if ($Service) { Stop-Agent }
        if ($secret) { Write-PrivateFile $pw $secret; $secret = $null }
        if ($configuration) { Write-PrivateFile $json $configuration }
    }
    foreach ($name in $files) {
        $target = Join-Path $InstallDir $name
        $staged = Join-Path $InstallDir ([IO.Path]::GetRandomFileName())
        try {
            [IO.File]::Copy((Join-Path $work $name), $staged)
            if ([IO.File]::Exists($target)) {
                [IO.File]::Replace($staged, $target, [NullString]::Value)
            } else { [IO.File]::Move($staged, $target) }
        } finally {
            if ([IO.File]::Exists($staged)) { [IO.File]::Delete($staged) }
        }
    }
    if ($mcp) {
        $backup = Join-Path $work 'previous'
        if ([IO.Directory]::Exists($destination)) { [IO.Directory]::Move($destination,$backup) }
        try { [IO.Directory]::Move($package,$destination) }
        catch {
            if ([IO.Directory]::Exists($backup)) { [IO.Directory]::Move($backup,$destination) }
            throw
        }
    }
    if ($Service) { Register-Agent }
    Add-UserPath
    Write-Output "Installed $Role (win32-x64) in $InstallDir"
    if ($agent -and !$Service) {
        $quoted = foreach ($word in $agentArgs) { "'" + $word.Replace("'", "''") + "'" }
        Write-Output ('& ' + ($quoted -join ' '))
    }
    if ($mcp) { Show-Mcp }
} finally {
    [Net.ServicePointManager]::SecurityProtocol = $oldProtocol
    if ([IO.Directory]::Exists($work)) { Remove-Item -LiteralPath $work -Recurse -Force }
}
