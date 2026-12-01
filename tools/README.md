# Thư mục `tools/` — WinSW Service Host cho máy trẻ

Kho mã nguồn không đính kèm tệp thực thi `.exe` của bên thứ ba. Trước khi chạy `scripts\install_agent.ps1` trên **máy trẻ**, hãy tải WinSW bản đã kiểm chứng và đặt vào thư mục này:

1. Tải `WinSW.NET461.exe` bản **v2.12.0** từ trang phát hành chính thức:
   https://github.com/winsw/winsw/releases/tag/v2.12.0
2. Kiểm tra mã băm SHA-256 trên PowerShell:
   ```powershell
   Get-FileHash .\WinSW.NET461.exe -Algorithm SHA256
   ```
   Giá trị hợp lệ phải khớp chính xác:
   ```text
   b5066b7bbdfba1293e5d15cda3caaea88fbeab35bd5b38c41c913d492aadfc4f
   ```
3. Đổi tên tệp thành `ogk-service-host.exe` và đặt tại `tools\ogk-service-host.exe`.

> Tệp `tools\ogk-service-host.exe` và tệp cấu hình `tools\ogk-service-host.xml` (do `install_agent.ps1` tự sinh) đều đã nằm trong `.gitignore`.
