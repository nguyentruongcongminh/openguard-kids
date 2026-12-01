# OpenGuard Kids - cai dat Agent tren may tre (Windows 10/11 x64, bao gom
# Windows 10 Home Single Language).
# Chay PowerShell voi quyen Administrator tren MAY CUA TRE.
# Viec script nay lam (cong khai, dung muc F5 cua de):
#   1. Tao thu muc C:\ProgramData\OpenGuardKids va dat ACL chi SYSTEM +
#      Administrators (chua config.json co bi mat thiet bi va CSDL). Rieng
#      thu muc con tray\ (chi chua tray.json: cong IPC + token IPC + ten tre)
#      cap Users quyen doc de Tray chay bang tai khoan tre ket noi duoc IPC.
#      Neu ma nguon dat ngoai C:\Users\, siet ACL chi Admin/SYSTEM duoc sua
#      va Users chi doc/chay (chong tre sua ma nguon service).
#   2. Cai Windows Service OpenGuardKidsAgent bang WinSW (tools\
#      ogk-service-host.exe): service chay agent o che do console bang
#      Python cua .venv, tu khoi dong cung Windows, tu chay lai khi loi.
#   3. Dang ky Scheduled Task OpenGuardKidsTray tu dong chay Tray UI bang
#      dung tai khoan Standard cua tre moi khi tre dang nhap (chay duoc ca
#      khi laptop dung pin, tai khoan Standard khong tu xoa duoc).
#   4. Tuy chon -EnableDns: tro DNS IPv4 (127.0.0.1) + IPv6 (::1) cho cac
#      card mang dang Up. Neu khong truyen -EnableDns, chay rieng
#      .\scripts\set_dns.ps1 sau khi kiem tra Tray chay on.
# Script KHONG an tien trinh/dich vu va KHONG cai co che chong go kieu ma doc:
# phu huynh go bang uninstall_agent.ps1 voi quyen Administrator.
# LUU Y FILE NAY CHI DUOC CHUA KY TU ASCII (Windows PowerShell 5.1 doc file
# .ps1 khong BOM theo ANSI; them dau tieng Viet se vo cu phap).

param(
    [string]$ChildUser = "",
    [switch]$EnableDns
)

$ErrorActionPreference = "Stop"

# --- 0. Kiem tra quyen Administrator
$isAdmin = ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) {
    throw "Hay mo PowerShell bang quyen Administrator (Run as administrator) roi chay lai."
}

$root = Split-Path -Parent $MyInvocation.MyCommand.Path | Split-Path -Parent
$dir = "$env:ProgramData\OpenGuardKids"
New-Item -ItemType Directory -Force -Path $dir | Out-Null

# --- 1. ACL (dung SID de khong phu thuoc ngon ngu Windows):
# Thu muc du lieu: chi SYSTEM (*S-1-5-18) + Administrators (*S-1-5-32-544).
# /remove:g go han ACE cua Users (*S-1-5-32-545) ma cac ban cai truoc da cap.
icacls $dir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" /remove:g "*S-1-5-32-545" | Out-Null
# Thu muc con tray\: Users duoc doc (tray.json khong chua bi mat thiet bi).
$trayDir = Join-Path $dir "tray"
New-Item -ItemType Directory -Force -Path $trayDir | Out-Null
icacls $trayDir /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)R" | Out-Null
Write-Host "ACL da ap: $dir chi SYSTEM/Administrators; $trayDir Users duoc doc."

# Canh bao neu ma nguon nam trong C:\Users\ (tai khoan tre thuong khong vao duoc thu muc cua admin)
$usersPrefix = Join-Path $env:SystemDrive "Users\"
if ($root.StartsWith($usersPrefix, [System.StringComparison]::OrdinalIgnoreCase)) {
    Write-Warning "Ma nguon dang dat trong '$root' (thuoc C:\Users\). Tai khoan Standard cua tre co the KHONG truy cap duoc de chay Tray. Nen chuyen du an ra C:\OpenGuardKids-v2."
} else {
    # Siet ACL thu muc du an: SYSTEM/Admins toan quyen, Users chi doc + chay (RX)
    icacls $root /inheritance:r /grant:r "*S-1-5-18:(OI)(CI)F" "*S-1-5-32-544:(OI)(CI)F" "*S-1-5-32-545:(OI)(CI)RX" /remove:g "*S-1-5-11" | Out-Null
    Write-Host "ACL thu muc du an: $root chi SYSTEM/Admins sua, Users chi doc/chay."
}

# --- 1b. Tai khoan Windows cua tre (cho watchdog WTS - F5.8):
# Tu boc tien to TENMAY\ neu phu huynh dan ket qua cua lenh whoami.
if ($ChildUser -like "*\*") {
    $ChildUser = $ChildUser.Split("\")[-1]
}
$ChildUser = $ChildUser.Trim()

function Get-EnabledLocalUserNames {
    try {
        return (Get-LocalUser | Where-Object { $_.Enabled } | ForEach-Object { $_.Name }) -join ", "
    } catch {
        return ""
    }
}

if ($ChildUser -ne "") {
    $lu = Get-LocalUser -Name $ChildUser -ErrorAction SilentlyContinue
    if ($null -eq $lu) {
        $avail = Get-EnabledLocalUserNames
        throw "Khong thay tai khoan Windows '$ChildUser' tren may nay. Cac tai khoan cuc bo dang bat: $avail"
    }
    try {
        $adminGroup = Get-LocalGroup -SID "S-1-5-32-544"
        $members = Get-LocalGroupMember -Group $adminGroup -ErrorAction Stop
        if ($members | Where-Object { $_.Name -like "*\$ChildUser" }) {
            Write-Warning "Tai khoan '$ChildUser' la Administrator - nen dung tai khoan Standard cho tre."
        }
    } catch {
        # PowerShell 5.1 co the loi Get-LocalGroupMember khi may gan Microsoft Account; bo qua canh bao.
    }
    $cfgPath = Join-Path $dir "config.json"
    if (Test-Path $cfgPath) {
        $cfg = Get-Content $cfgPath -Raw -Encoding UTF8 | ConvertFrom-Json
        $cfg | Add-Member -NotePropertyName child_windows_user -NotePropertyValue $ChildUser -Force
        $jsonOut = $cfg | ConvertTo-Json -Depth 10
        [System.IO.File]::WriteAllText($cfgPath, $jsonOut, (New-Object System.Text.UTF8Encoding $false))
        Write-Host "Da ghi child_windows_user = $ChildUser vao config.json."
    } else {
        throw "Chua co config.json (chua enroll) - hay chay enroll.py truoc, roi chay lai script nay voi -ChildUser."
    }
} else {
    $avail = Get-EnabledLocalUserNames
    throw "Thieu tham so -ChildUser. Hay chay lai: .\scripts\install_agent.ps1 -ChildUser <ten tai khoan cua tre>. Cac tai khoan cuc bo dang bat tren may nay: $avail"
}

# --- 2. Cai service bang WinSW
$venvPython = Join-Path $root ".venv\Scripts\python.exe"
$venvPythonw = Join-Path $root ".venv\Scripts\pythonw.exe"
if (Test-Path $venvPython) { $py = $venvPython } else { $py = (Get-Command python).Source }
if (Test-Path $venvPythonw) { $pyw = $venvPythonw } else { $pyw = $py }
Write-Host "Dung Python: $py"
$hostExe = Join-Path $root "tools\ogk-service-host.exe"
if (-not (Test-Path $hostExe)) {
    Write-Host "THIEU FILE: $hostExe - khong cai duoc service."
    exit 1
}

# Go ban service cu (pywin32 hoac WinSW) neu dang ton tai cung ten
$svc = Get-Service -Name "OpenGuardKidsAgent" -ErrorAction SilentlyContinue
if ($svc) {
    if ($svc.Status -eq "Running") { Stop-Service OpenGuardKidsAgent -Force }
    & $hostExe uninstall 2>$null | Out-Null
    $svc = Get-Service -Name "OpenGuardKidsAgent" -ErrorAction SilentlyContinue
    if ($svc) {
        sc.exe delete OpenGuardKidsAgent | Out-Null
        for ($i = 0; $i -lt 20; $i++) {
            Start-Sleep -Milliseconds 500
            if (-not (Get-Service -Name "OpenGuardKidsAgent" -ErrorAction SilentlyContinue)) { break }
        }
    }
    Write-Host "Da go service cu."
}

# Sinh file cau hinh WinSW theo dung duong dan that cua may nay
$esc = { param($s) [System.Security.SecurityElement]::Escape($s) }
$xml = @'
<service>
  <id>OpenGuardKidsAgent</id>
  <name>OpenGuard Kids Agent</name>
  <description>OpenGuard Kids: ap dung gioi han thoi gian va quy tac su dung do phu huynh cau hinh tren may cua tre. Luon hien cong khai qua bieu tuong khay he thong; khong giam sat len.</description>
  <executable>__PYEXE__</executable>
  <arguments>"__ROOT__\agent\service.py" --console</arguments>
  <workingdirectory>__ROOT__</workingdirectory>
  <startmode>Automatic</startmode>
  <onfailure action="restart" delay="5 sec" />
  <onfailure action="restart" delay="15 sec" />
  <onfailure action="restart" delay="60 sec" />
  <resetfailure>1 day</resetfailure>
  <logpath>__DATADIR__</logpath>
  <log mode="roll-by-size">
    <sizeThreshold>2048</sizeThreshold>
    <keepFiles>4</keepFiles>
  </log>
</service>
'@
$xml = $xml.Replace("__PYEXE__", (& $esc $py)).Replace("__ROOT__", (& $esc $root)).Replace("__DATADIR__", (& $esc $dir))
$xmlPath = Join-Path $root "tools\ogk-service-host.xml"
Set-Content -Path $xmlPath -Value $xml -Encoding ASCII

& $hostExe install | Out-Null
Write-Host "Da cai service OpenGuardKidsAgent (WinSW)."
# Service Recovery Options bo sung o tang SCM: restart sau 5s / 15s / 60s
sc.exe failure OpenGuardKidsAgent reset= 86400 actions= restart/5000/restart/15000/restart/60000 | Out-Null
Start-Service OpenGuardKidsAgent
Start-Sleep -Seconds 2
$svc = Get-Service OpenGuardKidsAgent
Write-Host "Trang thai service: $($svc.Status)"

# --- 3. Tu dong khoi dong Tray UI khi tre dang nhap (Scheduled Task)
# Dung Scheduled Task thay cho shortcut Startup vi: (a) phu huynh cai 1 lan tu
# tai khoan Admin khong can doi tai khoan; (b) tai khoan Standard cua tre khong
# tu xoa duoc; (c) bat AllowStartIfOnBatteries + DontStopIfGoingOnBatteries cho laptop.
$taskName = "OpenGuardKidsTray"
$trayScript = Join-Path $root "agent\tray.py"
try {
    Unregister-ScheduledTask -TaskName $taskName -Confirm:$false -ErrorAction SilentlyContinue
    $action = New-ScheduledTaskAction -Execute $pyw -Argument "`"$trayScript`"" -WorkingDirectory $root
    $trigger = New-ScheduledTaskTrigger -AtLogOn -User $ChildUser
    $principal = New-ScheduledTaskPrincipal -UserId $ChildUser -LogonType Interactive -RunLevel Limited
    $settings = New-ScheduledTaskSettingsSet `
        -AllowStartIfOnBatteries `
        -DontStopIfGoingOnBatteries `
        -ExecutionTimeLimit (New-TimeSpan -Seconds 0) `
        -MultipleInstances IgnoreNew `
        -StartWhenAvailable
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
        -Principal $principal -Settings $settings `
        -Description "OpenGuard Kids Tray UI: hien thi thoi gian con lai va ly do chan cong khai cho tre." | Out-Null
    Write-Host "Da dang ky tu chay Tray (Scheduled Task '$taskName') khi '$ChildUser' dang nhap."
} catch {
    Write-Warning "Khong tao duoc Scheduled Task '$taskName': $($_.Exception.Message). Phu huynh co the tao shortcut Startup thu cong theo huong dan Buoc 7."
}

# --- 4. DNS: tro ve 127.0.0.1 va ::1 de bat loc web
if ($EnableDns) {
    $setDns = Join-Path $root "scripts\set_dns.ps1"
    if (Test-Path $setDns) {
        & $setDns
    }
} else {
    Write-Host ""
    Write-Host "DE BAT LOC WEB (sau khi dang nhap thu tai khoan tre va thay bieu tuong khay):"
    Write-Host "  .\scripts\set_dns.ps1"
    Write-Host "KHOI PHUC DNS KHI CAN:"
    Write-Host "  .\scripts\reset_dns.ps1"
}
Write-Host ""
Write-Host "Luu y: tai khoan cua tre PHAI la Standard User (khong thuoc Administrators)."
