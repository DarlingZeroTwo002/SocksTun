param(
    [switch]$Remove,
    # Registry provider root; overridable so the backup/restore logic can be
    # tested against disposable test keys instead of real browser policies.
    [string]$PolicyRoot = 'HKCU:\Software\Policies'
)

$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($PolicyRoot)) { throw 'PolicyRoot must not be empty' }
$PolicyRoot = $PolicyRoot.TrimEnd('\', '/')
$webrtcJson = '[{"url":"*","handling":"disable_non_proxied_udp"}]'
$backupDir = Join-Path $env:LOCALAPPDATA 'SocksTun'
$backupPath = Join-Path $backupDir 'browser-policy-backup.json'

$targets = @(
    @{
        Name   = 'Google Chrome (current user)'
        SubKey = 'Google\Chrome'
        Values = @{
            WebRtcIPHandling    = @('String', 'disable_non_proxied_udp')
            WebRtcIPHandlingUrl = @('String', $webrtcJson)
            QuicAllowed         = @('DWord', 0)
        }
    },
    @{
        Name   = 'Microsoft Edge (current user)'
        SubKey = 'Microsoft\Edge'
        Values = @{
            WebRtcLocalhostIpHandling = @('String', 'disable_non_proxied_udp')
            WebRtcIPHandlingUrl       = @('String', $webrtcJson)
            QuicAllowed               = @('DWord', 0)
        }
    }
)
foreach ($target in $targets) {
    $target.Key = $PolicyRoot + '\' + $target.SubKey
}

function Test-RegistryValuePresent {
    param([string]$KeyPath, [string]$Name)
    if (-not (Test-Path -LiteralPath $KeyPath)) { return $false }
    $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
    return ($null -ne $k.GetValue($Name, $null))
}

function Remove-RegistryValueIfPresent {
    param([string]$KeyPath, [string]$Name)
    if (-not (Test-RegistryValuePresent -KeyPath $KeyPath -Name $Name)) { return }
    Remove-ItemProperty -LiteralPath $KeyPath -Name $Name -ErrorAction Stop
}

function Remove-KeyIfEmpty {
    param([string]$KeyPath)
    if (-not (Test-Path -LiteralPath $KeyPath)) { return }
    $k = Get-Item -LiteralPath $KeyPath -ErrorAction Stop
    if ($k.ValueCount -eq 0 -and $k.SubKeyCount -eq 0) {
        Remove-Item -LiteralPath $KeyPath -Force -ErrorAction Stop
        Write-Host ("Removed empty policy key {0}" -f $KeyPath)
    }
}

function ConvertFrom-SnapshotValue {
    param($Value, [string]$Kind)
    switch ($Kind) {
        'Binary' { return ,([byte[]]@($Value | ForEach-Object { [byte]$_ })) }
        'None'   { return ,([byte[]]@($Value | ForEach-Object { [byte]$_ })) }
        'MultiString' { return ,([string[]]@($Value)) }
        default { return $Value }
    }
}

function Test-RegistryValueEqual {
    param($Actual, $Expected, [string]$Kind)
    switch ($Kind) {
        'Binary' {
            return ([Convert]::ToBase64String([byte[]]$Actual) -ceq [Convert]::ToBase64String([byte[]]$Expected))
        }
        'None' {
            return ([Convert]::ToBase64String([byte[]]$Actual) -ceq [Convert]::ToBase64String([byte[]]$Expected))
        }
        'MultiString' {
            return ((@($Actual) -join "`0") -ceq (@($Expected) -join "`0"))
        }
        'DWord' { return ([uint64]$Actual -eq [uint64]$Expected) }
        'QWord' { return ([uint64]$Actual -eq [uint64]$Expected) }
        default { return ([string]$Actual -ceq [string]$Expected) }
    }
}

function Read-PolicyBackup {
    param([string]$Path)
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $backup = Get-Content -LiteralPath $Path -Raw -Encoding UTF8 | ConvertFrom-Json -ErrorAction Stop
    } catch {
        throw ("Browser policy backup is corrupt; no policy values were changed: {0}" -f $_.Exception.Message)
    }
    if ($null -eq $backup) { throw 'Browser policy backup is empty; no policy values were changed.' }
    foreach ($target in $targets) {
        $keyProp = $backup.PSObject.Properties[$target.Key]
        if ($null -eq $keyProp -or $null -eq $keyProp.Value) {
            throw ("Browser policy backup does not contain an entry for {0}; no policy values were changed." -f $target.Key)
        }
        foreach ($name in $target.Values.Keys) {
            $prop = $keyProp.Value.PSObject.Properties[$name]
            if ($null -eq $prop -or $null -eq $prop.Value) {
                throw ("Browser policy backup is missing {0}\{1}; no policy values were changed." -f $target.Key, $name)
            }
            $existedProp = $prop.Value.PSObject.Properties['Existed']
            if ($null -eq $existedProp) {
                throw ("Browser policy backup entry {0}\{1} is incomplete; no policy values were changed." -f $target.Key, $name)
            }
            if ([bool]$existedProp.Value) {
                $kindProp = $prop.Value.PSObject.Properties['Kind']
                if ($null -eq $kindProp -or [string]::IsNullOrWhiteSpace([string]$kindProp.Value)) {
                    throw ("Browser policy backup entry {0}\{1} has no value type; no policy values were changed." -f $target.Key, $name)
                }
                try { $null = [Microsoft.Win32.RegistryValueKind][string]$kindProp.Value }
                catch { throw ("Browser policy backup entry {0}\{1} has an unsupported value type; no policy values were changed." -f $target.Key, $name) }
            }
        }
    }
    return $backup
}

if ($Remove) {
    $backup = Read-PolicyBackup -Path $backupPath
    if ($null -eq $backup) {
        Write-Warning ('No policy backup was found at {0}. Only SocksTun-known values will be removed; previous values cannot be restored.' -f $backupPath)
    }

    foreach ($target in $targets) {
        $key = $target.Key
        if ($null -ne $backup) {
            $entry = $backup.PSObject.Properties[$key].Value
            foreach ($name in $target.Values.Keys) {
                $saved = $entry.PSObject.Properties[$name].Value
                if ([bool]$saved.Existed) {
                    if (-not (Test-Path -LiteralPath $key)) {
                        New-Item -Path $key -Force | Out-Null
                    }
                    $restoreValue = ConvertFrom-SnapshotValue -Value $saved.Value -Kind ([string]$saved.Kind)
                    New-ItemProperty -LiteralPath $key -Name $name -Value $restoreValue -PropertyType ([string]$saved.Kind) -Force -ErrorAction Stop | Out-Null
                    $rk = Get-Item -LiteralPath $key -ErrorAction Stop
                    $actual = $rk.GetValue($name, $null)
                    $actualKind = $rk.GetValueKind($name).ToString()
                    if ($actualKind -ne ([string]$saved.Kind) -or -not (Test-RegistryValueEqual -Actual $actual -Expected $restoreValue -Kind ([string]$saved.Kind))) {
                        throw ("Failed to verify restored value for {0}\{1}" -f $key, $name)
                    }
                } else {
                    Remove-RegistryValueIfPresent -KeyPath $key -Name $name
                }
            }
            Write-Host ("Restored previous WebRTC policy values for {0}" -f $target.Name)
        } else {
            foreach ($name in $target.Values.Keys) {
                Remove-RegistryValueIfPresent -KeyPath $key -Name $name
            }
            Write-Host ("Removed WebRTC hardening values for {0}" -f $target.Name)
        }
        Remove-KeyIfEmpty -KeyPath $key
    }

    if (Test-Path -LiteralPath $backupPath) {
        Remove-Item -LiteralPath $backupPath -Force -ErrorAction Stop
    }
    Write-Host 'Fully close and reopen Chrome and Edge so the reverted policy takes effect.'
    exit 0
}

# Save original policy state once (do not overwrite an existing pre-hardening backup).
if (-not (Test-Path -LiteralPath $backupPath)) {
    $snapshot = [ordered]@{}
    foreach ($target in $targets) {
        $key = $target.Key
        $keySnap = [ordered]@{}
        $rk = $null
        if (Test-Path -LiteralPath $key) {
            $rk = Get-Item -LiteralPath $key -ErrorAction Stop
        }
        foreach ($name in $target.Values.Keys) {
            if ($null -ne $rk -and $null -ne $rk.GetValue($name, $null)) {
                $keySnap[$name] = [ordered]@{
                    Existed = $true
                    Kind    = $rk.GetValueKind($name).ToString()
                    Value   = $rk.GetValue($name, $null)
                }
            } else {
                $keySnap[$name] = [ordered]@{
                    Existed = $false
                    Kind    = $null
                    Value   = $null
                }
            }
        }
        $snapshot[$key] = $keySnap
    }
    if (-not (Test-Path -LiteralPath $backupDir)) {
        New-Item -ItemType Directory -Path $backupDir -Force | Out-Null
    }
    $tmpPath = $backupPath + '.tmp'
    $json = $snapshot | ConvertTo-Json -Depth 5
    try {
        [System.IO.File]::WriteAllText($tmpPath, $json, (New-Object System.Text.UTF8Encoding($false)))
        Move-Item -LiteralPath $tmpPath -Destination $backupPath -Force
    } finally {
        if (Test-Path -LiteralPath $tmpPath) { Remove-Item -LiteralPath $tmpPath -Force -ErrorAction SilentlyContinue }
    }
    Write-Host ("Backed up previous browser policy values to {0}" -f $backupPath)
} else {
    Write-Host ("Keeping existing backup at {0}" -f $backupPath)
}

foreach ($target in $targets) {
    $key = $target.Key
    if (-not (Test-Path -LiteralPath $key)) {
        New-Item -Path $key -Force | Out-Null
    }
    foreach ($name in $target.Values.Keys) {
        $type = $target.Values[$name][0]
        $value = $target.Values[$name][1]
        New-ItemProperty -LiteralPath $key -Name $name -Value $value -PropertyType $type -Force | Out-Null
    }
    Write-Host ("Applied WebRTC hardening values for {0}" -f $target.Name)
}

Write-Host ''
Write-Host 'Note:'
Write-Host '  - Chrome and Edge will display "Managed by your organization" while HKCU policies are set.'
Write-Host '  - QuicAllowed=0 disables HTTP/3 (QUIC) globally in Chrome and Edge.'
Write-Host '  - Run "harden-browsers.cmd -Remove" to restore your previous values.'
Write-Host '  - Fully close and reopen Chrome and Edge (including background/tray processes) so policies take effect.'
