@echo off
rem SocksTun manual STUN/WebRTC UDP firewall helper.
rem SocksTun.exe manages the same rule itself through built-in netsh and never
rem auto-executes this file. Run this script manually only if you prefer the
rem standalone helper. Usage: block_leak.cmd [apply^|cleanup^|remove]
setlocal EnableExtensions
set "ACTION=%~1"
if "%ACTION%"=="" set "ACTION=apply"
if /I "%ACTION%"=="remove" set "ACTION=cleanup"
if /I "%ACTION%"=="apply" goto check_admin
if /I "%ACTION%"=="cleanup" goto check_admin
echo Usage: block_leak.cmd [apply^|cleanup]
exit /b 2

:check_admin
set "NETSH=%SystemRoot%\System32\netsh.exe"
set "IPCFG=%SystemRoot%\System32\ipconfig.exe"
set "FLTMC=%SystemRoot%\System32\fltmc.exe"
set "POWERSHELL=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%NETSH%" goto missing_tools
if not exist "%IPCFG%" goto missing_tools
if not exist "%FLTMC%" goto missing_tools
if not exist "%POWERSHELL%" goto missing_tools
"%FLTMC%" >nul 2>&1
if errorlevel 1 goto elevate
goto run_action

:missing_tools
echo [ERROR] Required Windows tools were not found under %SystemRoot%\System32.
set "RC=1"
if not defined SOCKSTUN_NONINTERACTIVE pause
exit /b 1

:elevate
echo [INFO] Requesting administrator privileges...
set "ST_SELF=%~f0"
set "ST_ACTION=%ACTION%"
"%POWERSHELL%" -NoLogo -NoProfile -Command "$ErrorActionPreference='Stop'; $p = Start-Process -FilePath $env:ST_SELF -ArgumentList $env:ST_ACTION -Verb RunAs -PassThru -Wait; exit $p.ExitCode"
exit /b %errorlevel%

:run_action
if /I "%ACTION%"=="cleanup" goto cleanup
goto apply

:apply
echo [1/3] Removing old SocksTun STUN block rule if present...
"%NETSH%" advfirewall firewall delete rule name="SocksTun_Block_STUN_UDP" >nul 2>&1
echo [2/3] Adding outbound STUN/WebRTC UDP block rule ^(3478, 19302, 5349, all profiles^)...
"%NETSH%" advfirewall firewall add rule name="SocksTun_Block_STUN_UDP" dir=out action=block enable=yes profile=any protocol=UDP remoteport=3478,19302,5349
if errorlevel 1 goto apply_add_failed
"%NETSH%" advfirewall firewall show rule name="SocksTun_Block_STUN_UDP" >nul 2>&1
if errorlevel 1 goto apply_verify_failed
echo [3/3] Flushing local DNS cache...
set "RC=0"
"%IPCFG%" /flushdns >nul
if errorlevel 1 goto apply_flush_failed
echo [OK] Leak-block firewall rule installed: SocksTun_Block_STUN_UDP
echo [NOTE] Outbound UDP 3478/19302/5349 is blocked globally ^(may affect VoIP/video calls^).
echo        Non-standard STUN ports, TCP TURN, and QUIC ^(UDP 443^) are not blocked by this rule.
goto finish

:apply_add_failed
echo [ERROR] Failed to add firewall rule. Ensure Windows Defender Firewall service is running.
set "RC=1"
goto finish

:apply_verify_failed
echo [ERROR] Firewall rule verification failed after creation; rolling back the new rule.
"%NETSH%" advfirewall firewall delete rule name="SocksTun_Block_STUN_UDP" >nul 2>&1
set "RC=1"
goto finish

:apply_flush_failed
echo [WARN] Firewall rule was installed, but flushing the local DNS cache failed.
set "RC=1"
goto finish

:cleanup
set "RC=0"
echo [1/2] Checking leak-block firewall rule SocksTun_Block_STUN_UDP...
"%NETSH%" advfirewall firewall show rule name="SocksTun_Block_STUN_UDP" >nul 2>&1
if errorlevel 1 goto cleanup_absent
echo Removing firewall rule SocksTun_Block_STUN_UDP...
"%NETSH%" advfirewall firewall delete rule name="SocksTun_Block_STUN_UDP"
if errorlevel 1 goto cleanup_delete_failed
"%NETSH%" advfirewall firewall show rule name="SocksTun_Block_STUN_UDP" >nul 2>&1
if not errorlevel 1 goto cleanup_still_present
echo [OK] Removed firewall rule SocksTun_Block_STUN_UDP.
goto cleanup_flush

:cleanup_absent
echo [INFO] Rule SocksTun_Block_STUN_UDP is not present.
goto cleanup_flush

:cleanup_delete_failed
echo [ERROR] Failed to delete firewall rule SocksTun_Block_STUN_UDP.
set "RC=1"
goto cleanup_flush

:cleanup_still_present
echo [ERROR] Firewall rule SocksTun_Block_STUN_UDP still exists after deletion.
set "RC=1"
goto cleanup_flush

:cleanup_flush
echo [2/2] Flushing local DNS cache...
"%IPCFG%" /flushdns >nul
if errorlevel 1 goto cleanup_flush_failed
if "%RC%"=="0" echo [OK] Cleanup finished.
goto finish

:cleanup_flush_failed
echo [ERROR] Failed to flush the local DNS cache.
set "RC=1"
goto finish

:finish
if not defined SOCKSTUN_NONINTERACTIVE pause
exit /b %RC%
