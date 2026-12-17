# OpenGuard Kids (v2) - Mau khoi chay OGK-Server bang 1 lenh.
# Cach dung:
#   1. Sao chep file nay thanh "chay-server.ps1" (file chay-server.ps1 da nam trong .gitignore).
#   2. Dan KHOA CHU (OGK_MASTER_KEY) cua ban vao dong ben duoi.
#   3. Mo PowerShell tai thu muc goc du an va chay:
#        Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
#        .\chay-server.ps1
# LUU Y: Khong chia se file chay-server.ps1 va khong dua len Git.

$ErrorActionPreference = "Stop"

$env:OGK_MASTER_KEY = "<DAN_KHOA_CHU_32_BYTES_BASE64_CUA_BAN_VAO_DAY>"
$env:OGK_TLS_CERT = Join-Path $PSScriptRoot "certs\server-cert.pem"

if ($env:OGK_MASTER_KEY -like "<*") {
    throw "Hay sua file chay-server.ps1 va dan OGK_MASTER_KEY that truoc khi chay."
}

Set-Location $PSScriptRoot
& (Join-Path $PSScriptRoot ".venv\Scripts\python.exe") (Join-Path $PSScriptRoot "scripts\run_server.py")
