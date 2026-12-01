# OpenGuard Kids - khoi phuc DNS tu dong (DHCP) tren MAY TRE.
# Chay PowerShell voi quyen Administrator khi can tam tat loc DNS hoac go agent.
# FILE NAY CHI DUOC CHUA KY TU ASCII.

$ErrorActionPreference = "Stop"

$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Hay mo PowerShell bang quyen Administrator (Run as administrator) roi chay lai."
}

$adapters = Get-NetAdapter | Where-Object { $_.Status -eq "Up" }
foreach ($ad in $adapters) {
    Set-DnsClientServerAddress -InterfaceIndex $ad.ifIndex -ResetServerAddresses
    Write-Host "Da khoi phuc DNS tu dong cho card '$($ad.Name)'."
}
Clear-DnsClientCache
Write-Host "Da xoa bo dem DNS. Kiem tra lai mang binh thuong."
