param(
    [switch]$Remove
)

$ErrorActionPreference = 'Stop'
$webrtcJson = '[{"url":"*","handling":"disable_non_proxied_udp"}]'

$targets = @(
    @{
        Name = 'Google Chrome (current user)'
        Path = 'HKCU:\Software\Policies\Google\Chrome'
        Values = @{
            WebRtcIPHandling    = @('String', 'disable_non_proxied_udp')
            WebRtcIPHandlingUrl = @('String', $webrtcJson)
            QuicAllowed         = @('DWord', 0)
        }
    },
    @{
        Name = 'Microsoft Edge (current user)'
        Path = 'HKCU:\Software\Policies\Microsoft\Edge'
        Values = @{
            WebRtcLocalhostIpHandling = @('String', 'disable_non_proxied_udp')
            WebRtcIPHandlingUrl       = @('String', $webrtcJson)
            QuicAllowed               = @('DWord', 0)
        }
    }
)

foreach ($target in $targets) {
    $key = $target.Path
    if ($Remove) {
        if (Test-Path -LiteralPath $key) {
            foreach ($name in $target.Values.Keys) {
                Remove-ItemProperty -LiteralPath $key -Name $name -ErrorAction SilentlyContinue
            }
        }
        Write-Host ("Removed WebRTC hardening values for {0}" -f $target.Name)
        continue
    }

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

if (-not $Remove) {
    Write-Host 'Fully close and reopen Chrome and Edge (also exit their background/tray processes) so the policies take effect.'
}
