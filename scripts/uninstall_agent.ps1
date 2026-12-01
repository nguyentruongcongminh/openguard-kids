# OpenGuard Kids - go Windows Service, Scheduled Task Tray va khoi phuc DNS.
# Chay PowerShell voi quyen Administrator tren MAY CUA TRE.
# Du lieu trong C:\ProgramData\OpenGuardKids (config + nhat ky su dung)
# DUOC GIU LAI - phu huynh tu xoa thu muc do neu muon go sach.
# FILE NAY CHI DUOC CHUA KY TU ASCII (ly do ghi trong install_agent.ps1).

$ErrorActionPreference = "Continue"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Hay mo PowerShell bang quyen Administrator (Run as administrator) roi chay lai."
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
$hostExe = Join-Path $root "tools\ogk-service-host.exe"

# 1. Khoi phuc DNS truoc khi dung service de may tre KHONG bi mat mang
$adapters = Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -eq "Up" }
foreach ($ad in $adapters) {
    $cur = Get-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ErrorAction SilentlyContinue
    $addrs = @()
    foreach ($c in $cur) { if ($c.ServerAddresses) { $addrs += $c.ServerAddresses } }
    if (($addrs -contains "127.0.0.1") -or ($addrs -contains "::1")) {
        Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses -ErrorAction SilentlyContinue
        Write-Host "Da khoi phuc DNS tu dong cho card '$($ad.Name)'."
    }
}
Clear-DnsClientCache -ErrorAction SilentlyContinue

# 2. Go Scheduled Task tu chay Tray + dung tien trinh tray.py neu dang chay
$task = Get-ScheduledTask -TaskName "OpenGuardKidsTray" -ErrorAction SilentlyContinue
if ($task) {
    Unregister-ScheduledTask -TaskName "OpenGuardKidsTray" -Confirm:$false -ErrorAction SilentlyContinue
    Write-Host "Da go Scheduled Task OpenGuardKidsTray."
}
Get-CimInstance Win32_Process -ErrorAction SilentlyContinue |
    Where-Object { $_.CommandLine -and ($_.CommandLine -like "*agent*tray.py*") } |
    ForEach-Object {
        Stop-Process -Id $_.ProcessId -Force -ErrorAction SilentlyContinue
        Write-Host "Da dung tien trinh Tray (PID $($_.ProcessId))."
    }

# 3. Go Windows Service OpenGuardKidsAgent
$svc = Get-Service -Name "OpenGuardKidsAgent" -ErrorAction SilentlyContinue
if (-not $svc) {
    Write-Host "Khong co service OpenGuardKidsAgent tren may nay."
} else {
    if ($svc.Status -eq "Running") { Stop-Service OpenGuardKidsAgent -Force -ErrorAction SilentlyContinue }
    if (Test-Path $hostExe) { & $hostExe uninstall 2>$null | Out-Null }
    $svc = Get-Service -Name "OpenGuardKidsAgent" -ErrorAction SilentlyContinue
    if ($svc) {
        sc.exe delete OpenGuardKidsAgent | Out-Null
        Write-Host "Da go service OpenGuardKidsAgent (sc.exe delete)."
    } else {
        Write-Host "Da go service OpenGuardKidsAgent."
    }
}
Write-Host "Du lieu tai C:\ProgramData\OpenGuardKids van duoc giu lai."
