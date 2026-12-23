<#
.SYNOPSIS
Offline installer of the CodeKavach air-gapped bundle on Windows (E39-02). Reads only this directory.

.DESCRIPTION
  .\install.ps1                  pip mode: a virtual environment at -Prefix
                                 (default %LOCALAPPDATA%\codekavach\venv), installed with
                                 pip install --no-index --find-links <wheel set> --require-hashes
  .\install.ps1 -Verify          only check the bundle against SHA256SUMS
  .\install.ps1 -Model FILE      copy one model weight into the models directory, only when its
                                 sha256 is in models\MODELS.json (GGUF or safetensors only)

Every file is checked against SHA256SUMS first; a mismatch stops the install. The user
configuration directory gets an access list for the current user only, the built-in "airgapped"
profile becomes the default in a new config.toml, and the dated advisory mirror is copied where
codekavach reads it. The sibling install.sh does the same on Linux and macOS.
#>
[CmdletBinding()]
param(
    [string]$Prefix = (Join-Path $env:LOCALAPPDATA 'codekavach\venv'),
    [string]$Python = '',
    [string]$Model = '',
    [switch]$Verify
)
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$Here = $PSScriptRoot
Set-Location $Here

Write-Host '==> verifying bundle contents'
$bad = @()
foreach ($line in Get-Content -LiteralPath (Join-Path $Here 'SHA256SUMS')) {
    if ($line -notmatch '^([0-9a-f]{64})  (.+)$') { throw "SHA256SUMS has a malformed line: $line" }
    $expected = $Matches[1]; $relative = $Matches[2]
    $path = Join-Path $Here ($relative -replace '/', '\')
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $bad += "$relative (missing)"; continue }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne $expected) { $bad += $relative }
}
if ($bad.Count -gt 0) { throw "these files do not match SHA256SUMS: $($bad -join ', ')" }
Write-Host '    all files match SHA256SUMS'
if ($Verify) { exit 0 }

$ConfigHome = if ($env:CODEKAVACH_HOME) { $env:CODEKAVACH_HOME } else { Join-Path $env:APPDATA 'codekavach' }
$DataHome = Join-Path $env:LOCALAPPDATA 'codekavach'

if ($Model) {
    # Refuse every weight file that is not GGUF or safetensors, or whose sha256 is not listed.
    $extension = [IO.Path]::GetExtension($Model).ToLowerInvariant()
    if ($extension -notin @('.gguf', '.safetensors')) {
        Write-Error "refused: ${Model}: only GGUF or safetensors weights are accepted"; exit 1
    }
    $list = Join-Path $Here 'models\MODELS.json'
    if (-not (Test-Path -LiteralPath $list)) { Write-Error 'refused: this bundle has no model checksum list'; exit 1 }
    $digest = (Get-FileHash -LiteralPath $Model -Algorithm SHA256).Hash.ToLowerInvariant()
    $listed = (Get-Content -Raw -LiteralPath $list | ConvertFrom-Json).models | Where-Object { $_.sha256 -eq $digest }
    if (-not $listed) { Write-Error "refused: ${Model}: sha256 $digest is not in models\MODELS.json"; exit 1 }
    $target = if ($env:CODEKAVACH_MODELS_DIR) { $env:CODEKAVACH_MODELS_DIR } else { Join-Path $DataHome 'models' }
    New-Item -ItemType Directory -Force -Path $target | Out-Null
    Copy-Item -LiteralPath $Model -Destination $target
    Write-Host "    $Model matches the checksum list; copied to $target"
    exit 0
}

if (-not $Python) {
    foreach ($candidate in @('py -3.13', 'py -3.12', 'python')) {
        $parts = $candidate.Split(' ')
        if (Get-Command $parts[0] -ErrorAction SilentlyContinue) {
            & $parts[0] @($parts[1..($parts.Length - 1)] | Where-Object { $_ }) -c 'import sys; sys.exit(0 if sys.version_info[:2] in ((3, 12), (3, 13)) else 1)' 2>$null
            if ($LASTEXITCODE -eq 0) { $Python = $candidate; break }
        }
    }
}
if (-not $Python) { throw 'Python 3.12 or 3.13 is required' }
$pyParts = $Python.Split(' ')
$pyArgs = @($pyParts[1..($pyParts.Length - 1)] | Where-Object { $_ })
$tag = & $pyParts[0] @pyArgs -c 'import sys; print(f"cp{sys.version_info[0]}{sys.version_info[1]}")'
$wheels = Get-ChildItem -Directory -Path (Join-Path $Here 'wheels') -Filter "$tag-win_amd64" | Select-Object -First 1
if (-not $wheels) {
    $sets = (Get-ChildItem -Directory -Path (Join-Path $Here 'wheels')).Name -join ', '
    throw "no wheel set for $tag on win_amd64; this bundle has: $sets"
}
Write-Host "==> creating $Prefix with $Python from $($wheels.Name)"
& $pyParts[0] @pyArgs -m venv $Prefix
$venvPython = Join-Path $Prefix 'Scripts\python.exe'
& $venvPython -m pip install --quiet --no-index --find-links $wheels.FullName --require-hashes -r (Join-Path $Here 'wheels\requirements.txt')
if ($LASTEXITCODE -ne 0) { throw 'pip install failed' }
$own = Get-ChildItem -Path (Join-Path $Here 'wheels') -Filter 'codekavach-*.whl' | Select-Object -First 1
& $venvPython -m pip install --quiet --no-index --no-deps $own.FullName
if ($LASTEXITCODE -ne 0) { throw 'pip install of codekavach failed' }

Write-Host '==> configuring'
New-Item -ItemType Directory -Force -Path $ConfigHome | Out-Null
# The Windows equivalent of mode 0700: inheritance off, full control for the current user only.
& icacls $ConfigHome /inheritance:r /grant:r "$($env:USERNAME):(OI)(CI)F" | Out-Null
# The KavachBank fixture and its recorded answers, for the replay provider named below.
$Sample = Join-Path $DataHome 'kavachbank'
New-Item -ItemType Directory -Force -Path $Sample | Out-Null
Copy-Item -Recurse -Force -Path (Join-Path $Here 'fixtures\kavachbank\*') -Destination $Sample
$config = Join-Path $ConfigHome 'config.toml'
# The rule packs are inside the wheel. An earlier installer copied them and named the copy in
# config.toml; the same pack loaded twice is refused, so that line goes.
$oldRules = 'rule_paths = ["' + ((Join-Path $DataHome 'rules') -replace '\\', '/') + '/mit"]'
if ((Test-Path -LiteralPath $config) -and ((Get-Content -LiteralPath $config) -contains $oldRules)) {
    $kept = Get-Content -LiteralPath $config | Where-Object { $_ -ne $oldRules }
    Set-Content -LiteralPath $config -Encoding utf8 -Value $kept
    Write-Host "    $config now uses the rule packs of the installed version"
}
if (-not (Test-Path -LiteralPath $config)) {
    $tapes = ($Sample -replace '\\', '/') + '/cassettes'
    Set-Content -LiteralPath $config -Encoding utf8 -Value "# Written by the air-gapped installer.`nprofile = `"airgapped`"`n`n[llm.providers.replay]`nkind = `"replay`"`ncassette_dir = `"$tapes`""
    Write-Host "    $config makes the airgapped profile the default"
} elseif (-not (Select-String -LiteralPath $config -Pattern '^\s*profile\s*=' -Quiet)) {
    Write-Host "    $config exists; add  profile = `"airgapped`"  to make it the default"
}
if (Test-Path -LiteralPath (Join-Path $Here 'sca\snapshot.json')) {
    $mirror = if ($env:CODEKAVACH_SCA_MIRROR) { $env:CODEKAVACH_SCA_MIRROR } else { Join-Path $DataHome 'sca' }
    New-Item -ItemType Directory -Force -Path $mirror | Out-Null
    Copy-Item -Recurse -Force -Path (Join-Path $Here 'sca\*') -Destination $mirror
    Write-Host "    advisory mirror copied to $mirror"
}
@"

Installed $Prefix\Scripts\codekavach.exe. Next steps:
  `$env:Path = "$Prefix\Scripts;`$env:Path"
  codekavach --offline doctor --category airgapped
  Copy-Item -Recurse $Sample `$HOME\kavachbank
  cd `$HOME; codekavach --offline scan kavachbank --provider replay --fail-on none
Without the Windows credential store, keep the vault key on a passphrase:
  `$env:CODEKAVACH_PRIVACY__VAULT__KEY_SOURCE = 'passphrase'
  `$env:CODEKAVACH_PRIVACY__VAULT__PASSPHRASE = 'env:CODEKAVACH_VAULT_PASSPHRASE'
"@ | Write-Host
