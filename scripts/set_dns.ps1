# OpenGuard Kids - bat loc web DNS (ca IPv4 127.0.0.1 va IPv6 ::1) tren MAY TRE.
# Chay PowerShell voi quyen Administrator sau khi service OpenGuardKidsAgent dang Running.
# FILE NAY CHI DUOC CHUA KY TU ASCII.

param([switch]$Force)

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Hay mo PowerShell bang quyen Administrator (Run as administrator) roi chay lai."
}

if (-not $Force) {
    $svc = Get-Service -Name "OpenGuardKidsAgent" -ErrorAction SilentlyContinue
    if ($null -eq $svc -or $svc.Status -ne "Running") {
        throw "Service OpenGuardKidsAgent chua Running. Hay cai/khoi dong service truoc de tranh mat mang (hoac dung -Force)."
    }
}

$adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
if (-not $adapters) {
    throw "Khong thay card mang nao dang ket noi (Status = Up)."
}

foreach ($ad in $adapters) {
    # Dat ca IPv4 va IPv6 trong 1 lenh (tranh ro DNS qua fe80::1 cua router).
    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ServerAddresses @("127.0.0.1", "::1")
    Write-Host "Da dat DNS 127.0.0.1 va ::1 cho card '$($ad.Name)'."
}
Clear-DnsClientCache
Write-Host ""
Write-Host "Ket qua DNS hien tai:"
$adapters | ForEach-Object {
    Get-DnsClientServerAddress -InterfaceIndex $_.ifIndex |
        Select-Object InterfaceAlias, AddressFamily, ServerAddresses
} | Format-Table -AutoSize
