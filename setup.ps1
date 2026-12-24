<#
CodeKavach set-up for Windows: from a fresh clone to a running dashboard in one command.

  .\setup.ps1                pick Docker or local mode, start the dashboard, print the login
  .\setup.ps1 -Check         run the health checks and an offline self-test
  .\setup.ps1 -Stop          stop the dashboard (data is kept)
  .\setup.ps1 -Uninstall     stop it and, after asking, delete its data
  .\setup.ps1 -Help          every option

Works in Windows PowerShell 5.1 and PowerShell 7. Needs no administrator rights. When Windows
refuses to run scripts:  powershell -ExecutionPolicy Bypass -File .\setup.ps1
Safe to run again: it keeps the mode, settings, data and port of the installation it finds, and
updates it. setup.sh does the same on Linux, macOS and WSL and takes the same options.

No secret is taken from the command line. The server makes the first admin password itself and
keeps it in a file that only its user can read until admin has signed in; this script shows it.
#>
[CmdletBinding(PositionalBinding = $false)]
param(
    [switch]$Docker, [switch]$Local, [string]$Port = '', [switch]$Pull,
    [switch]$Sample, [switch]$NoSample, [Alias('y')][switch]$Yes,
    [string]$DataDir = '', [string]$ProjectName = '', [switch]$NoStart,
    [string]$Provider = '', [string]$ApiKeyFile = '',
    [switch]$Check, [switch]$Status, [switch]$Stop, [switch]$Uninstall, [switch]$Purge,
    [Alias('h')][switch]$Help,
    # Only refused. Without it PowerShell reads -ApiKey as a short form of -ApiKeyFile.
    [Parameter(DontShow = $true)][string]$ApiKey = '',
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Rest = @()
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
# A program that writes to stderr or ends with an error code is judged by its exit code below.
$PSNativeCommandUseErrorActionPreference = $false

$Repo = $PSScriptRoot
$CalledFrom = (Get-Location).ProviderPath
$OnWindows = [IO.Path]::DirectorySeparatorChar -eq '\'
$GhcrImage = 'ghcr.io/jatinsingh1603/codekavach:latest'
$LocalImage = 'codekavach:local'
$UvInstaller = 'https://astral.sh/uv/0.13.8/install.ps1'
$HealthPath = '/api/v1/health'
$WaitSeconds = if ($env:CODEKAVACH_WAIT_SECONDS) { [int]$env:CODEKAVACH_WAIT_SECONDS } else { 180 }
$ConfigMark = '# Written by the CodeKavach set-up script; delete this file to undo.'

# ------------------------------------------------------------------------------------------
# Output
# ------------------------------------------------------------------------------------------
function Step([string]$Text) { Write-Host "==> $Text" -ForegroundColor Cyan }
function Info([string]$Text) { Write-Host "    $Text" }
function Good([string]$Text) { Write-Host " ok  $Text" -ForegroundColor Green }
function Warn([string]$Text) { Write-Host " !!  $Text" -ForegroundColor Yellow }
function Die([string]$Text, [string[]]$More = @()) {
    [Console]::Error.WriteLine("error: $Text")
    foreach ($line in $More) { [Console]::Error.WriteLine("       $line") }
    exit 1
}

function Show-Usage {
    Write-Host @'
CodeKavach set-up

Usage: .\setup.ps1 [options]

Without options the script picks a mode, starts the dashboard and prints the address, the admin
user name and the first password. Run it again to update: it keeps the mode, port and data.

Mode (default: the one already installed; else Docker when it runs with Compose v2; else local)
  -Docker               Run the dashboard, API and CLI in one container.
  -Local                Run from this checkout with uv (Python 3.12; Node 20 for the dashboard).

Set-up options
  -Port N               Port of the dashboard (default 8080, or the next free one).
  -Pull                 Docker: pull the published image instead of building it here.
  -Sample               Add the bundled KavachBank sample project (no scan is run).
  -NoSample             Do not add it and do not ask.
  -Yes                  Take the default answer to every question; never prompt.
  -DataDir DIR          Local: where the data lives (default %LOCALAPPDATA%\codekavach).
  -ProjectName NAME     Docker: Compose project name (default codekavach).
  -NoStart              Prepare everything but do not start the server.

Model key (optional; without one CodeKavach works offline)
  -Provider NAME        Hosted provider the key belongs to (set up here: agentrouter).
  -ApiKeyFile FILE      File whose first line is the API key. Without it, -Provider asks for
                        the key and does not show it. A key is never accepted as an argument.

Other actions
  -Check                Run the health checks and the offline self-test; report pass or fail.
  -Status               Say whether the dashboard is running and where (exit code 1: it is not).
  -Stop                 Stop the dashboard. Data and settings are kept.
  -Uninstall            Stop it and ask whether to delete its data. With -Yes the data is kept
                        unless -Purge is given too.
  -Purge                With -Uninstall: delete the data without asking.
  -Help                 Show this help.

Examples
  .\setup.ps1
  .\setup.ps1 -Local -Port 9000 -Sample
  .\setup.ps1 -Docker -Pull -Yes
  .\setup.ps1 -Provider agentrouter -ApiKeyFile $HOME\agentrouter.key
'@
}

# ------------------------------------------------------------------------------------------
# Arguments
# ------------------------------------------------------------------------------------------
if ($Help) { Show-Usage; exit 0 }
if ($ApiKey -or $Rest.Count -gt 0) {
    $name = if ($ApiKey) { '-ApiKey' } else { ($Rest[0] -split '[:=]')[0] }
    if ($name -match '^--?(api-?key|key|password)$') {
        Die 'a secret is never accepted as an argument (it would show in the process list)' @(
            'put the key in a file and pass -ApiKeyFile FILE, or pass -Provider and type it when asked')
    }
    Die "unknown option: $name" @('see .\setup.ps1 -Help')
}
$Actions = @(@($Check, $Status, $Stop, $Uninstall) | Where-Object { $_ })
if ($Actions.Count -gt 1) { Die 'choose one of -Check, -Status, -Stop and -Uninstall' }
if ($Docker -and $Local) { Die 'choose one of -Docker and -Local' }
if ($Sample -and $NoSample) { Die 'choose one of -Sample and -NoSample' }
if ($Purge -and -not $Uninstall) { Die '-Purge goes with -Uninstall' }
$PortGiven = $Port -ne ''
if ($PortGiven -and ($Port -notmatch '^\d{1,5}$' -or [int]$Port -lt 1 -or [int]$Port -gt 65535)) {
    Die '-Port needs a number between 1 and 65535'
}
if ($ProjectName -and $ProjectName -cnotmatch '^[a-z0-9][a-z0-9_-]*$') {
    Die '-ProjectName may hold lower-case letters, digits, - and _'
}
if ($ApiKeyFile) {
    if (-not $Provider) { $Provider = 'agentrouter' }
    if (-not [IO.Path]::IsPathRooted($ApiKeyFile)) { $ApiKeyFile = Join-Path $CalledFrom $ApiKeyFile }
    if (-not (Test-Path -LiteralPath $ApiKeyFile -PathType Leaf)) { Die "cannot read the key file: $ApiKeyFile" }
}
if ($Provider -and $Provider -ne 'agentrouter') {
    Die "-Provider $Provider is not set up by this script" @(
        'set up here: agentrouter', 'every other provider is described in docs/guide/providers.md')
}

# ------------------------------------------------------------------------------------------
# Small helpers
# ------------------------------------------------------------------------------------------
function Have([string]$Name) { [bool](Get-Command $Name -CommandType Application -ErrorAction SilentlyContinue) }

# Run a program without showing its output; its exit code decides. Windows PowerShell 5.1 turns
# redirected stderr lines into errors, so they must not stop the script here.
function Test-Run([string]$Program, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    try { & $Program @Arguments *> $null } catch { return $false }
    return $LASTEXITCODE -eq 0
}
function Read-Run([string]$Program, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    try { $lines = & $Program @Arguments 2>$null } catch { return '' }
    if ($LASTEXITCODE -ne 0) { return '' }
    return (@($lines) -join "`n").Trim()
}
# Run a program and show its output; returns its exit code.
function Invoke-Shown([string]$Program, [string[]]$Arguments) {
    $ErrorActionPreference = 'Continue'
    & $Program @Arguments | Out-Host
    return $LASTEXITCODE
}

function Test-Interactive { -not $Yes -and -not [Console]::IsInputRedirected }

function Confirm-Choice([string]$Question, [bool]$Default) {
    if (-not (Test-Interactive)) { return $Default }
    $hint = if ($Default) { 'Y/n' } else { 'y/N' }
    $answer = Read-Host "$Question [$hint]"
    if ($answer -eq '') { return $Default }
    return $answer -match '^(y|yes)$'
}

# Readable and writable for the current user only (mode 0600 or 0700 elsewhere).
function Protect-Item([string]$Path) {
    if (-not $OnWindows) {
        $mode = if (Test-Path -LiteralPath $Path -PathType Container) { '700' } else { '600' }
        & chmod $mode $Path
        return
    }
    $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $rights = if (Test-Path -LiteralPath $Path -PathType Container) { '(OI)(CI)F' } else { 'F' }
    & icacls $Path /inheritance:r /grant:r "*${me}:$rights" | Out-Null
    if ($LASTEXITCODE -ne 0) { Die "could not restrict the access to $Path" }
}

# Text files are UTF-8 without a byte order mark, which Docker Compose would read as a character.
function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object Text.UTF8Encoding $false))
}

# A new file that nobody else can read at any time: it is protected while it is still empty.
function New-PrivateFile([string]$Path, [string]$Text = '') {
    Write-Text $Path ''
    Protect-Item $Path
    if ($Text) { Write-Text $Path $Text }
}

function Get-Setting([string]$File, [string]$Key) {
    if (-not (Test-Path -LiteralPath $File)) { return '' }
    $found = ''
    foreach ($line in [IO.File]::ReadAllLines($File)) {
        if ($line.StartsWith("$Key=")) { $found = $line.Substring($Key.Length + 1).Trim() }
    }
    if ($found -match '^"(.*)"$' -or $found -match "^'(.*)'$") { $found = $Matches[1] }
    return $found
}

function Set-Setting([string]$File, [string]$Key, [string]$Value) {
    $lines = New-Object Collections.Generic.List[string]
    $done = $false
    if (Test-Path -LiteralPath $File) {
        foreach ($line in [IO.File]::ReadAllLines($File)) {
            if (-not $line.StartsWith("$Key=")) { $lines.Add($line); continue }
            if (-not $done) { $lines.Add("$Key=$Value"); $done = $true }
        }
    } else { New-PrivateFile $File }
    if (-not $done) { $lines.Add("$Key=$Value") }
    Write-Text $File (($lines -join "`n") + "`n")
}

function Test-PortBusy([int]$Number, [string]$HostName = '127.0.0.1') {
    $client = New-Object Net.Sockets.TcpClient
    try {
        $attempt = $client.BeginConnect($HostName, $Number, $null, $null)
        if (-not $attempt.AsyncWaitHandle.WaitOne(1000)) { return $false }
        $client.EndConnect($attempt)
        return $true
    } catch { return $false } finally { $client.Close() }
}

# A free port. A port named on the command line is used or refused.
function Select-Port([int]$Wanted, [string]$HostName) {
    if (-not (Test-PortBusy $Wanted $HostName)) { return $Wanted }
    if ($PortGiven) { Die "port $Wanted is in use by another program" @('choose another one with -Port') }
    foreach ($candidate in ($Wanted + 1)..([Math]::Min($Wanted + 200, 65535))) {
        if (-not (Test-PortBusy $candidate $HostName)) {
            Warn "port $Wanted is in use by another program; using $candidate"
            return $candidate
        }
    }
    Die "no free port found from $Wanted upwards; choose one with -Port"
}

function Test-Http([string]$Url) {
    try {
        $request = [Net.HttpWebRequest]::Create($Url)
        $request.Proxy = $null
        $request.Timeout = 5000
        $response = $request.GetResponse()
        $code = [int]$response.StatusCode
        $response.Close()
        return $code -eq 200
    } catch { return $false }
}

function Wait-Health([string]$Url, [scriptblock]$Alive = $null) {
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    Write-Host "    waiting for $Url " -NoNewline
    while (-not (Test-Http $Url)) {
        if ((Get-Date) -ge $deadline) { Write-Host " no answer after $WaitSeconds s"; return $false }
        if ($Alive -and -not (& $Alive)) { Write-Host ' the server stopped'; return $false }
        Write-Host '.' -NoNewline
        Start-Sleep -Seconds 2
    }
    Write-Host ' ready'
    return $true
}

$script:KeyStored = $false
function Save-Key([string]$File) {
    $key = ''
    if ($ApiKeyFile) {
        $key = [string](Get-Content -LiteralPath $ApiKeyFile -TotalCount 1)
        if (-not $key) { Die "the first line of the key file is empty: $ApiKeyFile" }
    } elseif ($Provider) {
        if (-not (Test-Interactive)) { Die '-Provider needs -ApiKeyFile when there is no terminal to ask on' }
        $typed = Read-Host "API key for $Provider (not shown; Enter to skip)" -AsSecureString
        $key = (New-Object Net.NetworkCredential '', $typed).Password
    }
    if ($key -cmatch '[^A-Za-z0-9_.:/+=~-]') { Die 'the API key holds a space or another character no key has' }
    if ($key) {
        Set-Setting $File 'CODEKAVACH_AGENTROUTER_API_KEY' $key
        Info "stored the $Provider key in $File"
    }
    if (Get-Setting $File 'CODEKAVACH_AGENTROUTER_API_KEY') { $script:KeyStored = $true }
}

# Keep the choice about the sample project; ask at the first set-up only.
function Save-Sample([string]$File, [bool]$First) {
    if ($Sample) { $choice = '1' } elseif ($NoSample) { $choice = '0' } elseif (-not $First) { return }
    elseif (Confirm-Choice 'Add the bundled KavachBank sample project, to try a scan on?' $false) { $choice = '1' }
    else { $choice = '0' }
    if ($choice -eq '1' -or (Get-Setting $File 'CODEKAVACH_SERVER_SAMPLE_PROJECT')) {
        Set-Setting $File 'CODEKAVACH_SERVER_SAMPLE_PROJECT' $choice
    }
}

# A first password the server would refuse is found here, not in a log.
function Test-AdminPassword([string]$File) {
    $chosen = Get-Setting $File 'CODEKAVACH_ADMIN_PASSWORD'
    if (-not $chosen) { return }
    # The published password of early releases (a pattern, so that no file spells it out).
    if ($chosen -match '^kavach-[a]dmin$') {
        Set-Setting $File 'CODEKAVACH_ADMIN_PASSWORD' ''
        Warn "removed the published admin password of an earlier release from $File; the server makes a new one"
    } elseif ($chosen.Length -lt 10) {
        Die "CODEKAVACH_ADMIN_PASSWORD in $File needs at least 10 characters" @(
            'or leave it empty: the server then makes one')
    }
}

function Show-Summary([string]$Url, [string]$Password, [string]$AdminLine, [string[]]$More) {
    Write-Host ''
    Write-Host 'CodeKavach is running.' -ForegroundColor Green
    Write-Host ''
    Write-Host "  Dashboard   $Url"
    Write-Host '  User name   admin'
    if ($Password) {
        Write-Host "  Password    $Password"
        Write-Host '              (made for the first sign-in, which asks you to choose your own)'
    } else { Write-Host "  Password    $AdminLine" }
    Write-Host "  API docs    $Url/api/docs"
    foreach ($line in $More) { Write-Host "  $line" }
    Write-Host ''
    Write-Host 'Next: sign in and open Getting started. It names your organisation, adds your first'
    Write-Host 'project (a .zip, a git address or a folder on the server) and runs a scan.'
    if ($script:KeyStored) {
        Write-Host 'The model key is stored. A scan uses it when you choose the provider agentrouter.'
    } else {
        Write-Host 'No model key is stored: scans run offline on this machine. To add a hosted model:'
        Write-Host '.\setup.ps1 -Provider agentrouter -ApiKeyFile FILE'
    }
    Write-Host ''
    Write-Host '  Check   .\setup.ps1 -Check           Stop     .\setup.ps1 -Stop'
    Write-Host '  Update  git pull; .\setup.ps1        Remove   .\setup.ps1 -Uninstall'
}

# The self-test is `selftest`; a CLI without it has it as `demo`.
function Get-SelfTestName([string]$Program, [string[]]$Arguments) {
    if (Test-Run $Program ($Arguments + @('selftest', '--help'))) { 'selftest' } else { 'demo' }
}

function Show-CheckResult([bool]$Failed) {
    Write-Host ''
    if ($Failed) { Write-Host 'FAIL  see the messages above.' -ForegroundColor Red; exit 1 }
    Write-Host 'PASS  CodeKavach is installed and works.' -ForegroundColor Green
}

# ==========================================================================================
# Docker mode
# ==========================================================================================
$EnvFile = Join-Path $Repo '.env'

function Test-DockerReady {
    (Have 'docker') -and (Test-Run 'docker' @('compose', 'version')) -and (Test-Run 'docker' @('info'))
}
function Get-DockerProject {
    if ($ProjectName) { return $ProjectName }
    $named = Get-Setting $EnvFile 'COMPOSE_PROJECT_NAME'
    if ($named) { return $named }
    if ($env:COMPOSE_PROJECT_NAME) { return $env:COMPOSE_PROJECT_NAME }
    return 'codekavach'
}
function Get-ProjectHome {
    # Backticks quote in the template: Windows PowerShell 5.1 drops double quotes inside an argument.
    $homes = Read-Run 'docker' @('ps', '-a', '--filter', "label=com.docker.compose.project=$Project",
        '--format', '{{.Label `com.docker.compose.project.working_dir`}}')
    return ($homes -split "`n")[0].Trim()
}
# A Compose project name is machine-wide. Never touch one that belongs to another checkout.
function Test-Foreign {
    $folder = Get-ProjectHome
    if (-not $folder) { return $false }
    return ($folder -replace '\\', '/').TrimEnd('/') -ne ($Repo -replace '\\', '/').TrimEnd('/')
}
function Deny-Foreign {
    if (Test-Foreign) {
        Die "a Compose project named $Project already exists and belongs to another folder:" @(
            (Get-ProjectHome),
            'manage it from there, or give this checkout its own name: .\setup.ps1 -Docker -ProjectName NAME')
    }
}
function Get-Compose([string[]]$Arguments) { return @('compose', '-p', $Project) + $Arguments }
function Test-DockerRunning {
    -not (Test-Foreign) -and [bool](Read-Run 'docker' (Get-Compose @('ps', '-q', '--status', 'running', 'codekavach')))
}
function Test-Volume { Test-Run 'docker' @('volume', 'inspect', "${Project}_codekavach-data") }
function Assert-Docker {
    if (-not (Have 'docker')) {
        Die 'Docker is not installed' @('install Docker Desktop, or use the local mode: .\setup.ps1 -Local')
    }
    if (-not (Test-Run 'docker' @('compose', 'version'))) {
        Die 'Docker Compose v2 is missing (docker compose version fails)' @(
            'update Docker Desktop, or use the local mode: .\setup.ps1 -Local')
    }
    if (-not (Test-Run 'docker' @('info'))) {
        Die 'Docker is installed but not running, or this user may not use it' @(
            'start Docker Desktop and run .\setup.ps1 again, or use the local mode: .\setup.ps1 -Local')
    }
}
function Get-DockerHost {
    $bind = Get-Setting $EnvFile 'CODEKAVACH_BIND'
    if (-not $bind -or $bind -eq '0.0.0.0') { return '127.0.0.1' }
    return $bind
}
function Get-DockerUrl { "http://$(Get-DockerHost):$(Get-Setting $EnvFile 'CODEKAVACH_PORT')" }

function Install-Docker {
    Assert-Docker
    Deny-Foreign
    Step "Docker mode (Compose project: $Project)"
    $first = $false
    if (Test-Path -LiteralPath $EnvFile) {
        Protect-Item $EnvFile
        Info 'keeping the settings in .env'
    } else {
        $example = Join-Path $Repo '.env.example'
        if (-not (Test-Path -LiteralPath $example)) { Die '.env.example is missing; is this a complete checkout?' }
        New-PrivateFile $EnvFile ([IO.File]::ReadAllText($example))
        Info 'created .env (readable by you only, ignored by git)'
        $first = $true
    }
    if (Test-Volume) { $first = $false } else { Test-AdminPassword $EnvFile }
    if ($Project -ne 'codekavach' -and $Project -ne (Get-Setting $EnvFile 'COMPOSE_PROJECT_NAME')) {
        Set-Setting $EnvFile 'COMPOSE_PROJECT_NAME' $Project
    }
    Save-Key $EnvFile
    Save-Sample $EnvFile $first

    $hostName = Get-DockerHost
    $current = Get-Setting $EnvFile 'CODEKAVACH_PORT'
    $wanted = if ($PortGiven) { $Port } elseif ($current) { $current } else { '8080' }
    if (-not ((Test-DockerRunning) -and $wanted -eq $current)) { $wanted = [string](Select-Port ([int]$wanted) $hostName) }
    if ($wanted -ne $current) { Set-Setting $EnvFile 'CODEKAVACH_PORT' $wanted }

    $image = if ($env:CODEKAVACH_IMAGE) { $env:CODEKAVACH_IMAGE } else { Get-Setting $EnvFile 'CODEKAVACH_IMAGE' }
    if (-not $image) { $image = $LocalImage }
    $pulling = [bool]$Pull
    if ($image -like 'ghcr.io/*') { $pulling = $true } elseif ($pulling) { $image = $GhcrImage }
    if ($pulling) {
        Step "Pulling $image"
        if ((Invoke-Shown 'docker' @('pull', $image)) -ne 0) {
            if (-not (Test-Run 'docker' @('image', 'inspect', $image))) {
                Die "could not pull $image" @(
                    "check the network, or build the image here: set CODEKAVACH_IMAGE=$LocalImage in .env and",
                    'run .\setup.ps1 -Docker without -Pull')
            }
            Warn "could not pull $image; using the copy that is already on this machine"
        }
    }
    if ($image -ne (Get-Setting $EnvFile 'CODEKAVACH_IMAGE')) { Set-Setting $EnvFile 'CODEKAVACH_IMAGE' $image }
    # What is set in this shell must not override what was just written to .env.
    foreach ($name in 'CODEKAVACH_PORT', 'CODEKAVACH_IMAGE', 'CODEKAVACH_SERVER_SAMPLE_PROJECT') {
        Remove-Item -Path "Env:$name" -ErrorAction SilentlyContinue
    }
    if (-not $pulling) {
        Step "Building the image $image (the first build takes a few minutes)"
        if ((Invoke-Shown 'docker' (Get-Compose @('build', 'codekavach'))) -ne 0) {
            Die 'the image build failed' @(
                'behind a proxy, configure it for Docker: docs/guide/install.md#troubleshooting',
                'or use the published image: .\setup.ps1 -Docker -Pull')
        }
    }
    if ($NoStart) { Good 'prepared; start it with: .\setup.ps1'; return }

    Step 'Starting the container'
    if ((Invoke-Shown 'docker' (Get-Compose @('up', '-d', '--no-build', 'codekavach'))) -ne 0) {
        Die 'the container could not be started'
    }
    $base = Get-DockerUrl
    if (-not (Wait-Health "$base$HealthPath")) {
        Invoke-Shown 'docker' (Get-Compose @('logs', '--tail', '40', 'codekavach')) | Out-Null
        Die 'the server did not become healthy' @("its log is above, or: docker compose -p $Project logs codekavach")
    }
    $initial = Read-Run 'docker' (Get-Compose @('exec', '-T', 'codekavach', 'cat', '/data/initial-admin-password'))
    $adminLine = if (Get-Setting $EnvFile 'CODEKAVACH_ADMIN_PASSWORD') {
        'the one you chose; before the first sign-in, CODEKAVACH_ADMIN_PASSWORD in .env'
    } else { "the one you chose at the first sign-in (lost? docker compose -p $Project exec codekavach codekavach admin reset-password)" }
    Show-Summary $base $initial $adminLine @("Data        Docker volume ${Project}_codekavach-data", "Settings    $EnvFile")
}

function Test-DockerInstall {
    Assert-Docker
    Deny-Foreign
    if (-not (Test-DockerRunning)) { Die 'the container is not running' @('start it with .\setup.ps1') }
    $failed = $false
    Step 'Health checks (codekavach doctor)'
    if ((Invoke-Shown 'docker' (Get-Compose @('exec', '-T', '-w', '/data', 'codekavach', 'codekavach', 'doctor'))) -ne 0) { $failed = $true }
    $selftest = Get-SelfTestName 'docker' (Get-Compose @('exec', '-T', 'codekavach', 'codekavach'))
    Step "Offline self-test (codekavach $selftest)"
    $run = @('exec', '-T', '-w', '/tmp', 'codekavach', 'codekavach', $selftest, '--out', '/tmp/codekavach-selftest')
    if (Test-Run 'docker' (Get-Compose $run)) { Good 'the offline self-test passed' } else {
        Warn 'the offline self-test failed; run it to see why:'
        Info "docker compose -p $Project $($run -join ' ')"
        $failed = $true
    }
    Test-Run 'docker' (Get-Compose @('exec', '-T', 'codekavach', 'rm', '-rf', '/tmp/codekavach-selftest')) | Out-Null
    $base = Get-DockerUrl
    if (Test-Http "$base$HealthPath") { Good "the server answers on $base" } else {
        Warn "the server does not answer on $base"
        $failed = $true
    }
    Show-CheckResult $failed
}

function Stop-Docker {
    Assert-Docker
    Deny-Foreign
    Step "Stopping the container (Compose project: $Project)"
    if ((Invoke-Shown 'docker' (Get-Compose @('stop'))) -ne 0) { Die 'the container could not be stopped' }
    Good 'stopped; the data is kept. Start again with .\setup.ps1'
}

function Uninstall-Docker {
    Assert-Docker
    Deny-Foreign
    Step "Removing the containers (Compose project: $Project)"
    if ($Purge -or ((Test-Interactive) -and (Confirm-Choice 'Also delete ALL CodeKavach data (projects, scans, reports, users) and .env? This cannot be undone.' $false))) {
        if ((Invoke-Shown 'docker' (Get-Compose @('down', '--volumes', '--remove-orphans'))) -ne 0) { Die 'the containers could not be removed' }
        Remove-Item -LiteralPath $EnvFile -Force -ErrorAction SilentlyContinue
        Good 'removed the containers, the data volume and .env'
    } else {
        if ((Invoke-Shown 'docker' (Get-Compose @('down', '--remove-orphans'))) -ne 0) { Die 'the containers could not be removed' }
        Good "removed the containers; the data volume ${Project}_codekavach-data and .env are kept"
        Info 'delete them too with: .\setup.ps1 -Docker -Uninstall -Purge'
    }
    Info 'the image stays; docker image ls lists it and docker image rm removes it'
}

function Show-DockerStatus {
    if ((Test-DockerReady) -and (Test-DockerRunning)) { Good "running in Docker: $(Get-DockerUrl)"; return }
    Info 'not running in Docker'
    exit 1
}

# ==========================================================================================
# Local mode
# ==========================================================================================
$Venv = Join-Path $Repo '.venv'
$Bin = if ($OnWindows) { Join-Path $Venv 'Scripts' } else { Join-Path $Venv 'bin' }
$Suffix = if ($OnWindows) { '.exe' } else { '' }
$Cli = Join-Path $Bin "codekavach$Suffix"
$Python = Join-Path $Bin "python$Suffix"
$DataDirRecord = Join-Path $Venv 'codekavach-data-dir'

function Get-DefaultDataDir {
    if ($OnWindows) { return Join-Path $env:LOCALAPPDATA 'codekavach' }
    if ($env:XDG_DATA_HOME) { return Join-Path $env:XDG_DATA_HOME 'codekavach' }
    return Join-Path $HOME '.local/share/codekavach'
}
# The data directory: -DataDir, else the one of the last set-up of this checkout, else the default.
if ($DataDir) {
    if (-not [IO.Path]::IsPathRooted($DataDir)) { $DataDir = Join-Path $CalledFrom $DataDir }
} elseif (Test-Path -LiteralPath $DataDirRecord) {
    $DataDir = ([IO.File]::ReadAllText($DataDirRecord)).Trim()
} else { $DataDir = Get-DefaultDataDir }
$DataDir = [IO.Path]::GetFullPath($DataDir).TrimEnd('\', '/')
$LocalEnv = Join-Path $DataDir 'setup.env'
$PidFile = Join-Path $DataDir 'server.pid'
$LogFile = Join-Path $DataDir 'server.log'
$OutFile = Join-Path $DataDir 'server.out.log'
$ServerDir = Join-Path $DataDir 'server'
$PassFile = Join-Path $DataDir 'vault.passphrase'

# The process of the pid file, when it is our server. The number alone does not say so: after a
# restart of the machine it may belong to any other program, so the start time must match too.
function Get-ServerProcess {
    if (-not (Test-Path -LiteralPath $PidFile)) { return $null }
    $parts = ([IO.File]::ReadAllText($PidFile)).Trim() -split ' '
    if ($parts.Count -ne 2 -or $parts[0] -notmatch '^\d+$' -or $parts[1] -notmatch '^\d+$') { return $null }
    $process = Get-Process -Id ([int]$parts[0]) -ErrorAction SilentlyContinue
    if (-not $process -or $process.HasExited) { return $null }
    # Outside Windows .NET works the start time out from the clock, so it differs a little each time.
    $apart = $process.StartTime.ToUniversalTime() - [DateTime]::FromFileTimeUtc([long]$parts[1])
    if ([Math]::Abs($apart.TotalSeconds) -gt 2) { return $null }
    return $process
}

function Install-Uv {
    if (-not (Have 'uv')) {
        $userBin = Join-Path (Join-Path $HOME '.local') 'bin'
        if (Test-Path -LiteralPath (Join-Path $userBin "uv$Suffix")) {
            $env:PATH = $userBin + [IO.Path]::PathSeparator + $env:PATH
        }
    }
    if (Have 'uv') { return }
    Step 'uv is not installed'
    Info 'uv installs Python 3.12 and the dependencies. Its official installer puts it in your home'
    Info 'directory (.local\bin) and needs no administrator rights. The command is:'
    Info "  irm $UvInstaller | iex"
    if (-not (Confirm-Choice 'Run it now?' $true)) {
        Die 'the local mode needs uv' @('install it with the command above and run .\setup.ps1 again')
    }
    $shell = (Get-Process -Id $PID).Path
    if ((Invoke-Shown $shell @('-NoProfile', '-ExecutionPolicy', 'Bypass', '-Command', "irm $UvInstaller | iex")) -ne 0) {
        Die 'the installer of uv failed' @('install uv yourself: https://docs.astral.sh/uv/')
    }
    $env:PATH = (Join-Path (Join-Path $HOME '.local') 'bin') + [IO.Path]::PathSeparator + $env:PATH
    if (-not (Have 'uv')) { Die 'uv was installed but is not on PATH' @('open a new terminal and run .\setup.ps1 again') }
}

$script:DashboardMissing = $false
function Build-Dashboard {
    $ui = Join-Path $Repo 'ui'
    $index = Join-Path (Join-Path $ui 'dist') 'index.html'
    $built = Test-Path -LiteralPath $index
    if ($built) {
        $when = (Get-Item -LiteralPath $index).LastWriteTimeUtc
        $sources = @('src', 'public', 'index.html', 'package-lock.json', 'vite.config.ts') |
            ForEach-Object { Join-Path $ui $_ } | Where-Object { Test-Path -LiteralPath $_ }
        $newer = Get-ChildItem -LiteralPath $sources -Recurse -File | Where-Object { $_.LastWriteTimeUtc -gt $when } | Select-Object -First 1
        if (-not $newer) { Info 'the dashboard is up to date (ui/dist)'; return }
    }
    $major = 0
    if ((Have 'node') -and (Read-Run 'node' @('--version')) -match '^v(\d+)') { $major = [int]$Matches[1] }
    if ($major -ge 20 -and (Have 'npm')) {
        Step "Building the dashboard (Node $major)"
        Push-Location $ui
        try {
            $failed = (Invoke-Shown 'npm' @('ci', '--no-audit', '--no-fund')) -ne 0
            if (-not $failed) { $failed = (Invoke-Shown 'npm' @('run', 'build')) -ne 0 }
        } finally { Pop-Location }
        if ($failed -or -not (Test-Path -LiteralPath $index)) {
            Die 'the dashboard build failed' @(
                'behind a proxy: npm config set proxy http://HOST:PORT (docs/guide/install.md#troubleshooting)')
        }
    } elseif ($built) {
        Warn 'Node 20 or newer is missing; the dashboard stays the one that was built earlier'
    } else {
        Warn 'Node 20 or newer with npm is missing, so the dashboard cannot be built'
        Info 'the server will run with the REST API and its documentation only (no web pages)'
        Info 'install Node 20 or newer from https://nodejs.org and run .\setup.ps1 again, or use Docker'
        $script:DashboardMissing = $true
    }
}

# Where there is no usable credential store the command line cannot keep the key of the pseudonym
# vault. Give it a passphrase file instead, unless the user has a configuration file already. The
# server has a key of its own in its data directory either way.
function Set-VaultKey {
    $reply = Read-Run $Cli @('doctor', '--json', '--check', 'secrets:keyring')
    if ($reply -and (($reply | ConvertFrom-Json).data.checks | Select-Object -First 1).status -eq 'pass') { return }
    $reply = Read-Run $Cli @('config', 'path', '--json')
    if (-not $reply) { return }
    $config = [string](($reply | ConvertFrom-Json).data.paths | Where-Object { $_.label -eq 'user config' } | Select-Object -First 1).path
    if (-not $config) { return }
    if (Test-Path -LiteralPath $config) {
        if (Select-String -LiteralPath $config -Pattern '^\[privacy\.vault\]' -Quiet) { return }
        Warn "scans on the command line need a vault key and there is no usable credential store; add to ${config}:"
        Info '[privacy.vault]'
        Info 'key_source = "passphrase"'
        Info 'passphrase = "file:/path/to/a/file/only/you/can/read"'
        return
    }
    if (-not (Test-Path -LiteralPath $PassFile)) {
        $bytes = New-Object byte[] 32
        $random = [Security.Cryptography.RandomNumberGenerator]::Create()
        $random.GetBytes($bytes)
        $random.Dispose()
        New-PrivateFile $PassFile (-join ($bytes | ForEach-Object { $_.ToString('x2') }))
    }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $config) | Out-Null
    New-PrivateFile $config (@(
        $ConfigMark,
        '# There is no usable credential store here, so the key of the pseudonym vault is derived from a',
        '# passphrase kept in a file that only you can read.',
        '[privacy.vault]',
        'key_source = "passphrase"',
        "passphrase = 'file:$PassFile'", '') -join "`n")
    Set-Setting $LocalEnv 'CODEKAVACH_SETUP_CONFIG' $config
    Info 'command-line scans: no usable credential store, so the vault key comes from a passphrase file'
    Info "  wrote $config and $PassFile (readable by you only)"
}

# What the running server was started with: the version of the code and every setting.
function Get-Fingerprint {
    $text = ''
    if (Have 'git') { $text = Read-Run 'git' @('-C', $Repo, 'rev-parse', 'HEAD') }
    if (-not $text) { $text = [IO.File]::ReadAllText((Join-Path $Repo 'uv.lock')) }
    $index = Join-Path (Join-Path (Join-Path $Repo 'ui') 'dist') 'index.html'
    if (Test-Path -LiteralPath $index) { $text += [IO.File]::ReadAllText($index) }
    $text += ([IO.File]::ReadAllLines($LocalEnv) | Where-Object { -not $_.StartsWith('CODEKAVACH_SETUP_STARTED=') }) -join "`n"
    $sha = [Security.Cryptography.SHA256]::Create()
    $digest = $sha.ComputeHash([Text.Encoding]::UTF8.GetBytes($text))
    $sha.Dispose()
    return (-join ($digest | ForEach-Object { $_.ToString('x2') })).Substring(0, 32)
}

function Start-Server([int]$Number) {
    $now = Get-Fingerprint
    if (Get-ServerProcess) {
        if ($now -eq (Get-Setting $LocalEnv 'CODEKAVACH_SETUP_STARTED')) {
            Info 'the server is already running with this version and these settings'
            return
        }
        Info 'the version or a setting changed; a restart applies it and ends a scan that is running'
        if (-not (Confirm-Choice 'Restart the server now?' $true)) {
            Warn 'the running server keeps the old version and settings until .\setup.ps1 runs again'
            return
        }
        Stop-Local
    }
    Step "Starting the server on port $Number"
    # The settings reach the server in its environment, and are taken out of this one again.
    $before = @{}
    foreach ($line in [IO.File]::ReadAllLines($LocalEnv)) {
        if ($line -cnotmatch '^([A-Z][A-Z0-9_]*)=' -or $line.StartsWith('CODEKAVACH_SETUP_')) { continue }
        $name = $Matches[1]
        if (-not $before.ContainsKey($name)) { $before[$name] = [Environment]::GetEnvironmentVariable($name) }
        [Environment]::SetEnvironmentVariable($name, (Get-Setting $LocalEnv $name))
    }
    foreach ($file in $LogFile, $OutFile) { New-PrivateFile $file }
    $serve = @{
        FilePath = $Cli
        ArgumentList = @('serve', '--host', '127.0.0.1', '--port', "$Number", '--data-dir', "`"$ServerDir`"")
        RedirectStandardError = $LogFile
        RedirectStandardOutput = $OutFile
        PassThru = $true
    }
    if ($OnWindows) { $serve.WindowStyle = 'Hidden' }
    try { $process = Start-Process @serve } finally {
        foreach ($name in $before.Keys) { [Environment]::SetEnvironmentVariable($name, $before[$name]) }
    }
    New-PrivateFile $PidFile "$($process.Id) $($process.StartTime.ToUniversalTime().ToFileTimeUtc())"
    if (-not (Wait-Health "http://127.0.0.1:$Number$HealthPath" { [bool](Get-ServerProcess) })) {
        Get-Content -LiteralPath $LogFile -Tail 30 | Out-Host
        Die 'the server did not start' @("its log is $LogFile")
    }
    Set-Setting $LocalEnv 'CODEKAVACH_SETUP_STARTED' $now
}

function Install-Local {
    Step "Local mode (data in $DataDir)"
    if ($DataDir -ne (Get-DefaultDataDir) -and -not (Test-Path -LiteralPath $LocalEnv) -and
        -not (Test-Path -LiteralPath $ServerDir) -and (Test-Path -LiteralPath $DataDir) -and
        @(Get-ChildItem -LiteralPath $DataDir -Force).Count -gt 0) {
        Die "$DataDir is not empty and holds no CodeKavach data" @('name an empty or a new directory with -DataDir')
    }
    Install-Uv
    Step 'Installing CodeKavach and its dependencies with uv'
    # --inexact: a contributor's environment keeps its development tools.
    if ((Invoke-Shown 'uv' @('sync', '--locked', '--inexact', '--no-dev', '--extra', 'server', '--extra', 'reports')) -ne 0) {
        Die 'uv sync failed' @('behind a proxy: $env:HTTPS_PROXY = "http://HOST:PORT" and run .\setup.ps1 again')
    }
    if (-not (Test-Path -LiteralPath $Cli)) { Die 'the codekavach command was not installed in .venv' }
    Write-Text $DataDirRecord "$DataDir`n"
    if (-not (Test-Run $Python @('-c', 'import weasyprint'))) {
        Warn 'PDF reports need the Pango library, which this machine lacks; every other format works'
        Info 'how to install it: docs/guide/install.md#troubleshooting'
    }
    Build-Dashboard

    New-Item -ItemType Directory -Force -Path $DataDir | Out-Null
    Protect-Item $DataDir
    $newServer = -not (Test-Path -LiteralPath (Join-Path $ServerDir 'server.db'))
    $first = $false
    if (-not (Test-Path -LiteralPath $LocalEnv)) { New-PrivateFile $LocalEnv; $first = $newServer }
    if ($newServer) { Test-AdminPassword $LocalEnv }
    Save-Key $LocalEnv
    Save-Sample $LocalEnv $first
    Set-VaultKey

    $current = Get-Setting $LocalEnv 'CODEKAVACH_SETUP_PORT'
    $wanted = if ($PortGiven) { $Port } elseif ($current) { $current } else { '8080' }
    if (-not ((Get-ServerProcess) -and $wanted -eq $current)) { $wanted = [string](Select-Port ([int]$wanted) '127.0.0.1') }
    if ($wanted -ne $current) { Set-Setting $LocalEnv 'CODEKAVACH_SETUP_PORT' $wanted }
    if ($NoStart) { Good 'prepared; start it with: .\setup.ps1'; return }
    Start-Server ([int]$wanted)

    $initialFile = Join-Path $ServerDir 'initial-admin-password'
    $initial = if (Test-Path -LiteralPath $initialFile) { ([IO.File]::ReadAllText($initialFile)).Trim() } else { '' }
    $adminLine = if (Get-Setting $LocalEnv 'CODEKAVACH_ADMIN_PASSWORD') {
        "the one you chose; before the first sign-in, CODEKAVACH_ADMIN_PASSWORD in $LocalEnv"
    } else { "the one you chose at the first sign-in (lost? & `"$Cli`" admin reset-password --data-dir `"$ServerDir`")" }
    $more = @("Data        $DataDir", "Log         $LogFile")
    if ($script:DashboardMissing) { $more += 'Note        the web pages are not built (Node 20 or newer is missing)' }
    else { $more += "Terminal    & `"$Cli`" scan PATH" }
    Show-Summary "http://127.0.0.1:$wanted" $initial $adminLine $more
}

function Test-LocalInstall {
    if (-not (Test-Path -LiteralPath $Cli)) { Die 'CodeKavach is not installed in .venv' @('run .\setup.ps1 -Local first') }
    $failed = $false
    Step 'Health checks (codekavach doctor)'
    if ((Invoke-Shown $Cli @('doctor')) -ne 0) { $failed = $true }
    $selftest = Get-SelfTestName $Cli @()
    Step "Offline self-test (codekavach $selftest)"
    $out = Join-Path ([IO.Path]::GetTempPath()) ('codekavach-' + [Guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $out | Out-Null
    Push-Location $out
    try { $passed = Test-Run $Cli @($selftest, '--out', (Join-Path $out 'result')) } finally {
        Pop-Location
        Remove-Item -LiteralPath $out -Recurse -Force -ErrorAction SilentlyContinue
    }
    if ($passed) { Good 'the offline self-test passed' } else {
        Warn "the offline self-test failed; run it to see why: & `"$Cli`" $selftest --out selftest-out"
        $failed = $true
    }
    if (Get-ServerProcess) {
        $base = "http://127.0.0.1:$(Get-Setting $LocalEnv 'CODEKAVACH_SETUP_PORT')"
        if (Test-Http "$base$HealthPath") { Good "the server answers on $base" } else {
            Warn "the server runs but does not answer on $base; its log is $LogFile"
            $failed = $true
        }
    } else { Info 'the server is not running (start it with .\setup.ps1)' }
    Show-CheckResult $failed
}

function Stop-Local {
    $process = Get-ServerProcess
    if (-not $process) {
        Info 'the server is not running'
        Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
        return
    }
    Step "Stopping the server (process $($process.Id))"
    # /T: the command starts Python as a child process, which has to end with it.
    if ($OnWindows) { & taskkill /PID $process.Id /T /F | Out-Null } else { & kill $process.Id }
    if (-not $process.WaitForExit(20000)) { Stop-Process -Id $process.Id -Force }
    Remove-Item -LiteralPath $PidFile -Force -ErrorAction SilentlyContinue
    Good "stopped; the data is kept in $DataDir"
}

function Uninstall-Local {
    Stop-Local
    if (-not (Test-Path -LiteralPath $LocalEnv) -and -not (Test-Path -LiteralPath $ServerDir)) {
        Info "there is no CodeKavach data in $DataDir"
    } elseif ($Purge -or ((Test-Interactive) -and (Confirm-Choice "Delete ALL CodeKavach data in $DataDir (projects, scans, reports, users)? This cannot be undone." $false))) {
        $config = Get-Setting $LocalEnv 'CODEKAVACH_SETUP_CONFIG'
        if ($config -and (Test-Path -LiteralPath $config) -and (Get-Content -LiteralPath $config -TotalCount 1) -eq $ConfigMark) {
            Remove-Item -LiteralPath $config -Force
            Info "removed $config (written by this script)"
        }
        # Only what the set-up and the server made: the directory may hold something else.
        foreach ($item in $ServerDir, $LocalEnv, $LogFile, $OutFile, $PidFile, $PassFile, $DataDirRecord) {
            if (Test-Path -LiteralPath $item) { Remove-Item -LiteralPath $item -Recurse -Force }
        }
        if (@(Get-ChildItem -LiteralPath $DataDir -Force -ErrorAction SilentlyContinue).Count -eq 0) {
            Remove-Item -LiteralPath $DataDir -Force -ErrorAction SilentlyContinue
            Good "deleted $DataDir"
        } else { Good "deleted the CodeKavach data in $DataDir; other files there were left alone" }
    } else {
        Good "the data in $DataDir is kept"
        Info 'delete it too with: .\setup.ps1 -Local -Uninstall -Purge'
    }
    Info 'the Python environment and the built dashboard stay in this checkout; delete the folders'
    Info '.venv, ui\node_modules and ui\dist to remove them'
}

function Show-LocalStatus {
    $process = Get-ServerProcess
    if ($process) {
        Good "running locally: http://127.0.0.1:$(Get-Setting $LocalEnv 'CODEKAVACH_SETUP_PORT') (process $($process.Id))"
        return
    }
    Info 'not running locally'
    exit 1
}

# ==========================================================================================
# Mode choice
# ==========================================================================================
Push-Location $Repo
try {
    $Project = Get-DockerProject
    $chosen = ''
    if ($Docker) { $chosen = 'docker' } elseif ($Local) { $chosen = 'local' } else {
        # The mode of the installation of this checkout, if there is one.
        $ready = (Test-DockerReady) -and -not (Test-Foreign)
        if ($ready -and (Read-Run 'docker' (Get-Compose @('ps', '-aq', 'codekavach')))) { $chosen = 'docker' }
        elseif ((Test-Path -LiteralPath $DataDirRecord) -and (Test-Path -LiteralPath $LocalEnv)) { $chosen = 'local' }
        elseif ($ready -and (Test-Path -LiteralPath $EnvFile) -and (Test-Volume)) { $chosen = 'docker' }
        elseif ($Status) { Info 'CodeKavach is not set up here; run .\setup.ps1'; exit 1 }
        elseif ($Actions.Count -gt 0) {
            Die 'no CodeKavach installation of this checkout was found' @(
                'run .\setup.ps1 first, or name the mode: -Docker or -Local (with its -DataDir)')
        } elseif (Test-DockerReady) { $chosen = 'docker' } else {
            $chosen = 'local'
            if (Have 'docker') { Info 'Docker is not running, or Compose v2 is missing: using the local mode' }
            else { Info 'Docker is not installed: using the local mode' }
        }
    }
    if ($chosen -eq 'docker') {
        if ($Check) { Test-DockerInstall } elseif ($Status) { Show-DockerStatus } elseif ($Stop) { Stop-Docker }
        elseif ($Uninstall) { Uninstall-Docker } else { Install-Docker }
    } else {
        if ($Check) { Test-LocalInstall } elseif ($Status) { Show-LocalStatus } elseif ($Stop) { Stop-Local }
        elseif ($Uninstall) { Uninstall-Local } else { Install-Local }
    }
} finally { Pop-Location }
exit 0
