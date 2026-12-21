param(
    [switch]$SkipTests
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
$workspace = Split-Path -Parent $Root

$go = $null
$cmd = Get-Command go -ErrorAction SilentlyContinue
if ($cmd) { $go = $cmd.Source }
if (-not $go) {
    foreach ($candidate in @(
        (Join-Path $workspace '.tools\go127\bin\go.exe'),
        (Join-Path $Root '.tools\go127\bin\go.exe'),
        'C:\Program Files\Go\bin\go.exe'
    )) {
        if (Test-Path -LiteralPath $candidate) { $go = $candidate; break }
    }
}
if (-not $go) { throw 'Go 1.27+ was not found. Install Go or place the portable toolchain in .tools\go127.' }

$env:CGO_ENABLED = '0'
$env:GOTOOLCHAIN = 'local'
# Prefer the portable cache prepared in this workspace when present, so the
# build is repeatable even if the machine-wide Go cache is empty.
$localGopath = Join-Path $workspace '.gopath'
if (Test-Path -LiteralPath (Join-Path $localGopath 'pkg\mod')) {
    if (-not $env:GOPATH) { $env:GOPATH = $localGopath }
    if (-not $env:GOMODCACHE) { $env:GOMODCACHE = Join-Path $localGopath 'pkg\mod' }
}
$localGocache = Join-Path $workspace '.gocache'
if (Test-Path -LiteralPath $localGocache) { $env:GOCACHE = $localGocache }
# Keep Go's temporary work directories inside the workspace; some managed
# Windows sessions deny the default profile Temp directory to build tokens.
$gotmp = Join-Path $workspace '.tools\go-tmp'
New-Item -ItemType Directory -Force -Path $gotmp | Out-Null
$env:GOTMPDIR = $gotmp
$env:TMP = $gotmp
$env:TEMP = $gotmp

Push-Location $Root
try {
    $syso = Join-Path $Root 'rsrc_windows_amd64.syso'
    $genrsrc = Join-Path $Root 'tools\genrsrc.go'
    if (Test-Path -LiteralPath $genrsrc) {
        # Generates RT_ICON, RT_GROUP_ICON, RT_VERSION (PE metadata), and
        # RT_MANIFEST (Common Controls 6, required by Walk tooltips).
        & $go run $genrsrc
        if ($LASTEXITCODE -ne 0) { throw 'genrsrc failed' }
    } else {
        $rsrc = Join-Path $workspace '.tools\bin\rsrc.exe'
        if (Test-Path -LiteralPath $rsrc) {
            & $rsrc -arch amd64 -manifest assets/app.manifest -ico internal/assets/app.ico -o $syso
            if ($LASTEXITCODE -ne 0) { throw 'rsrc failed' }
        }
    }
    if (-not (Test-Path -LiteralPath $syso)) {
        throw 'rsrc_windows_amd64.syso is missing. Regenerate it with tools/genrsrc.go.'
    }
    if (-not $SkipTests) {
        & $go test ./...
        if ($LASTEXITCODE -ne 0) { throw 'go test failed' }
        & $go vet ./...
        if ($LASTEXITCODE -ne 0) { throw 'go vet failed' }
    }
    $dist = Join-Path $Root 'dist'
    New-Item -ItemType Directory -Force -Path $dist | Out-Null
    $out = Join-Path $dist 'SocksTun.exe'
    & $go build -trimpath -ldflags '-s -w -H=windowsgui' -o $out .
    if ($LASTEXITCODE -ne 0) { throw 'go build failed' }
    $item = Get-Item -LiteralPath $out
    Write-Host ("Built {0} ({1:N0} bytes)" -f $item.FullName, $item.Length)
} finally {
    Pop-Location
}
