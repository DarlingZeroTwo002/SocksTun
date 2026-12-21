[CmdletBinding()]
param(
    [string]$Version = '0.2.0',
    [switch]$SkipBuild,
    [switch]$SkipTests,
    [string]$OutputDir = '',
    [string]$DeployDir = ''
)

$ErrorActionPreference = 'Stop'
$Root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($Root)) { $Root = Split-Path -Parent $MyInvocation.MyCommand.Path }
if ([string]::IsNullOrWhiteSpace($OutputDir)) { $OutputDir = Split-Path -Parent $Root }
$utf8NoBom = New-Object System.Text.UTF8Encoding($false)
Add-Type -AssemblyName System.IO.Compression
Add-Type -AssemblyName System.IO.Compression.FileSystem

function Get-ManifestLines {
    param([string]$Directory)
    $manifest = Join-Path $Directory 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { return @() }
    return @(Get-Content -LiteralPath $manifest -Encoding UTF8 | Where-Object { $_.Trim() -ne '' })
}

function Assert-ReleaseDirectory {
    param([string]$Directory)
    $manifest = Join-Path $Directory 'SHA256SUMS.txt'
    if (-not (Test-Path -LiteralPath $manifest -PathType Leaf)) { throw "Missing SHA256SUMS.txt in $Directory" }
    $listed = @{}
    foreach ($line in Get-ManifestLines -Directory $Directory) {
        if ($line -notmatch '^([0-9a-f]{64})  ([^\\/]+)$') { throw "Invalid SHA256SUMS.txt line: $line" }
        $hash = $Matches[1]
        $name = $Matches[2]
        if ($listed.ContainsKey($name)) { throw "Duplicate manifest entry: $name" }
        $listed[$name] = $hash
        $path = Join-Path $Directory $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { throw "Manifest entry is missing on disk: $name" }
        $got = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
        if ($got -ne $hash) { throw "SHA-256 mismatch for ${name}: got $got expected $hash" }
    }
    if ($listed.Count -eq 0) { throw "SHA256SUMS.txt is empty in $Directory" }
    $actual = @(Get-ChildItem -LiteralPath $Directory -File | Where-Object { $_.Name -ne 'SHA256SUMS.txt' -and $_.Extension -ne '.zip' } | ForEach-Object { $_.Name })
    foreach ($name in $actual) {
        if (-not $listed.ContainsKey($name)) { throw "Release file is not covered by SHA256SUMS.txt: $name" }
    }
    return $listed.Count
}

function New-ZipFromDirectory {
    param([string]$SourceDir, [string]$ZipPath)
    $base = (Resolve-Path -LiteralPath $SourceDir).Path.TrimEnd('\', '/')
    $stream = [System.IO.File]::Open($ZipPath, [System.IO.FileMode]::Create, [System.IO.FileAccess]::ReadWrite, [System.IO.FileShare]::None)
    try {
        # Build entries explicitly with forward slashes. .NET Framework's
        # CreateFromDirectory writes backslashes for nested paths, which is not
        # portable across ZIP readers.
        $archive = New-Object System.IO.Compression.ZipArchive($stream, [System.IO.Compression.ZipArchiveMode]::Create, $false)
        try {
            foreach ($file in (Get-ChildItem -LiteralPath $SourceDir -Recurse -File -Force | Sort-Object FullName)) {
                $relative = $file.FullName.Substring($base.Length).TrimStart('\', '/').Replace('\', '/')
                $entry = $archive.CreateEntry($relative, [System.IO.Compression.CompressionLevel]::Optimal)
                $entry.LastWriteTime = $file.LastWriteTime
                $inStream = [System.IO.File]::OpenRead($file.FullName)
                try {
                    $outStream = $entry.Open()
                    try { $inStream.CopyTo($outStream) } finally { $outStream.Dispose() }
                } finally { $inStream.Dispose() }
            }
        } finally { $archive.Dispose() }
    } finally { $stream.Dispose() }
}

if (-not $SkipBuild) {
    Write-Host '=== Building with tests and go vet ==='
    & (Join-Path $Root 'build.ps1') -SkipTests:$SkipTests
}

$dist = Join-Path $Root 'dist'
$exe = Join-Path $dist 'SocksTun.exe'
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'dist\SocksTun.exe is missing; run build.ps1 first.' }
$vi = (Get-Item -LiteralPath $exe).VersionInfo
if ($vi.ProductName -ne 'SocksTun' -or $vi.ProductVersion -ne $Version) {
    throw ("Build metadata mismatch: ProductName={0} ProductVersion={1}, expected SocksTun {2}" -f $vi.ProductName, $vi.ProductVersion, $Version)
}
if ([string]::IsNullOrWhiteSpace($vi.FileDescription) -or [string]::IsNullOrWhiteSpace($vi.CompanyName)) {
    throw 'PE VersionInfo is incomplete (FileDescription/CompanyName empty).'
}

if (-not (Test-Path -LiteralPath $OutputDir)) { New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null }
$OutputDir = (Resolve-Path -LiteralPath $OutputDir).Path

$stage = Join-Path $dist ("SocksTun-$Version-win64")
if (Test-Path -LiteralPath $stage) { Remove-Item -LiteralPath $stage -Recurse -Force }
New-Item -ItemType Directory -Path $stage -Force | Out-Null

$releaseMap = @(
    @{ Source = (Join-Path $dist 'SocksTun.exe'); Name = 'SocksTun.exe' },
    @{ Source = (Join-Path $Root 'internal\assets\wintun_amd64.dll'); Name = 'wintun.dll' },
    @{ Source = (Join-Path $Root 'block_leak.cmd'); Name = 'block_leak.cmd' },
    @{ Source = (Join-Path $Root 'harden-browsers.cmd'); Name = 'harden-browsers.cmd' },
    @{ Source = (Join-Path $Root 'harden-browsers.ps1'); Name = 'harden-browsers.ps1' },
    @{ Source = (Join-Path $Root 'README.md'); Name = 'README.md' },
    @{ Source = (Join-Path $Root 'THIRD_PARTY_NOTICES.md'); Name = 'THIRD_PARTY_NOTICES.md' },
    @{ Source = (Join-Path $Root 'THIRD_PARTY_LICENSES.txt'); Name = 'THIRD_PARTY_LICENSES.txt' },
    @{ Source = (Join-Path $Root 'assets\WINTUN-LICENSE.txt'); Name = 'WINTUN-LICENSE.txt' }
)
foreach ($item in $releaseMap) {
    if (-not (Test-Path -LiteralPath $item.Source -PathType Leaf)) { throw "Release input missing: $($item.Source)" }
    Copy-Item -LiteralPath $item.Source -Destination (Join-Path $stage $item.Name) -Force
}

$manifestLines = @()
foreach ($file in (Get-ChildItem -LiteralPath $stage -File | Sort-Object Name)) {
    if ($file.Name -eq 'SHA256SUMS.txt') { continue }
    $hash = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
    $manifestLines += ("{0}  {1}" -f $hash, $file.Name)
}
[System.IO.File]::WriteAllText((Join-Path $stage 'SHA256SUMS.txt'), (($manifestLines -join "`n") + "`n"), $utf8NoBom)
$releaseCount = Assert-ReleaseDirectory -Directory $stage

$winZip = Join-Path $OutputDir ("SocksTun-$Version-win64.zip")
if (Test-Path -LiteralPath $winZip) { Remove-Item -LiteralPath $winZip -Force }
New-ZipFromDirectory -SourceDir $stage -ZipPath $winZip

$verifyRoot = Join-Path $dist ("_verify-" + [Guid]::NewGuid().ToString('N'))
try {
    $verifyWin = Join-Path $verifyRoot 'win64'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($winZip, $verifyWin)
    $zipCount = Assert-ReleaseDirectory -Directory $verifyWin
    if ($zipCount -ne $releaseCount) { throw 'Extracted release manifest count mismatch' }
} finally {
    if (Test-Path -LiteralPath $verifyRoot) { Remove-Item -LiteralPath $verifyRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

$srcStageRoot = Join-Path $dist '_source-stage'
$srcStage = Join-Path $srcStageRoot 'sockstun'
if (Test-Path -LiteralPath $srcStageRoot) { Remove-Item -LiteralPath $srcStageRoot -Recurse -Force }
New-Item -ItemType Directory -Path $srcStage -Force | Out-Null
Get-ChildItem -LiteralPath $Root -Force | Where-Object {
    $_.Name -ne 'dist' -and $_.Name -notmatch '\.(log|tmp)$'
} | ForEach-Object {
    Copy-Item -LiteralPath $_.FullName -Destination $srcStage -Recurse -Force
}
$requiredSource = @('go.mod', 'go.sum', 'main.go', 'build.ps1', 'package.ps1', 'README.md', 'THIRD_PARTY_LICENSES.txt', 'tools\genrsrc.go', 'tools\genlicenses.ps1')
foreach ($rel in $requiredSource) {
    if (-not (Test-Path -LiteralPath (Join-Path $srcStage $rel) -PathType Leaf)) { throw "Source archive input missing: $rel" }
}
$srcZip = Join-Path $OutputDir ("SocksTun-$Version-source.zip")
if (Test-Path -LiteralPath $srcZip) { Remove-Item -LiteralPath $srcZip -Force }
New-ZipFromDirectory -SourceDir $srcStageRoot -ZipPath $srcZip

try {
    $verifySrc = Join-Path $verifyRoot 'source'
    [System.IO.Compression.ZipFile]::ExtractToDirectory($srcZip, $verifySrc)
    foreach ($rel in $requiredSource) {
        if (-not (Test-Path -LiteralPath (Join-Path $verifySrc "sockstun\$rel") -PathType Leaf)) { throw "Source ZIP missing $rel" }
    }
    if (Test-Path -LiteralPath (Join-Path $verifySrc 'sockstun\dist')) { throw 'Source ZIP unexpectedly contains dist/' }
} finally {
    if (Test-Path -LiteralPath $verifyRoot) { Remove-Item -LiteralPath $verifyRoot -Recurse -Force -ErrorAction SilentlyContinue }
}

if (-not [string]::IsNullOrWhiteSpace($DeployDir)) {
    if (-not (Test-Path -LiteralPath $DeployDir -PathType Container)) { throw "DeployDir does not exist: $DeployDir" }
    $DeployDir = (Resolve-Path -LiteralPath $DeployDir).Path
    foreach ($file in Get-ChildItem -LiteralPath $stage -File) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $DeployDir $file.Name) -Force
    }
    Copy-Item -LiteralPath $winZip -Destination (Join-Path $DeployDir (Split-Path -Leaf $winZip)) -Force
    $deployedCount = Assert-ReleaseDirectory -Directory $DeployDir
    if ($deployedCount -ne $releaseCount) { throw 'Deployed release manifest count mismatch' }
    Write-Host ("Deployed {0} verified files to {1}" -f $deployedCount, $DeployDir)
}

Write-Host ''
Write-Host ("Release files verified: {0}" -f $releaseCount)
Write-Host ("Win64 ZIP:  {0} ({1:N0} bytes)" -f $winZip, (Get-Item -LiteralPath $winZip).Length)
Write-Host ("Source ZIP: {0} ({1:N0} bytes)" -f $srcZip, (Get-Item -LiteralPath $srcZip).Length)
