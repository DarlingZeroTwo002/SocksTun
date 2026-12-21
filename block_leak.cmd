@echo off
setlocal EnableExtensions
set "ACTION=%~1"
if "%ACTION%"=="" set "ACTION=apply"
if /I "%ACTION%"=="cleanup" goto cleanup
if /I "%ACTION%"=="remove" goto cleanup
if /I not "%ACTION%"=="apply" (
    echo Usage: block_leak.cmd [apply^|cleanup]
    exit /b 2
)

net session >nul 2>&1
if %errorlevel% neq 0 (
    echo [INFO] Requesting administrator privileges...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'apply' -Verb RunAs"
    exit /b
)

echo [1/3] Removing old SocksTun STUN block rule if present...
netsh advfirewall firewall delete rule name="SocksTun_Block_STUN_UDP" >nul 2>&1

echo [2/3] Adding outbound STUN/WebRTC UDP block rule ^(3478^, 19302^, 5349^)...
netsh advfirewall firewall add rule name="SocksTun_Block_STUN_UDP" dir=out action=block protocol=UDP remoteport=3478,19302,5349 >nul
if %errorlevel% neq 0 (
    echo [ERROR] Failed to add firewall rule. Ensure Windows Defender Firewall service is running.
    if not defined SOCKSTUN_NONINTERACTIVE pause
    exit /b 1
)

echo [3/3] Flushing local DNS cache...
ipconfig /flushdns >nul
echo [OK] Leak-block firewall rule installed: SocksTun_Block_STUN_UDP
exit /b 0

:cleanup
net session >nul 2>&1
if %errorlevel% neq 0 (
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -ArgumentList 'cleanup' -Verb RunAs"
    exit /b
)
echo Removing leak-block firewall rule SocksTun_Block_STUN_UDP...
netsh advfirewall firewall delete rule name="SocksTun_Block_STUN_UDP" >nul 2>&1
exit /b 0
