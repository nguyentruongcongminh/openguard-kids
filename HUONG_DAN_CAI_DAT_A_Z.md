# Hướng dẫn cài đặt OpenGuard Kids v2 từ A tới Z

Tài liệu này hướng dẫn chi tiết từng bước cài đặt, kết nối, vận hành và gỡ bỏ **OpenGuard Kids v2** trên hai máy Windows thật trong cùng mạng LAN/Wi-Fi gia đình:

- **Máy phụ huynh (OGK-Server + Web Dashboard):** quản lý hồ sơ trẻ, hạn mức giờ, lịch tuần 7×48, luật ứng dụng/web, duyệt yêu cầu và xem báo cáo.
- **Máy trẻ (OGK-Agent + Tray UI + DNS Proxy):** thi hành luật minh bạch, luôn hiển thị biểu tượng khay hệ thống cho trẻ, đếm thời gian dùng thật, chặn ứng dụng/web và gửi yêu cầu tới phụ huynh.

> **Thứ tự bắt buộc:** Hoàn thành **Phần A (Máy phụ huynh)** và xác nhận kết nối mạng trước, sau đó mới thực hiện **Phần B (Máy trẻ)**. Chỉ bật lọc DNS (`set_dns.ps1`) ở bước cuối cùng sau khi Windows Service và biểu tượng Tray đã hoạt động ổn định.

---

## 0. Yêu cầu hệ thống và chuẩn bị trước khi cài

| Hạng mục | Máy phụ huynh (Server) | Máy trẻ (Agent) |
|---|---|---|
| **Hệ điều hành** | Windows 10 / 11 (64-bit) | Windows 10 / 11 (64-bit, hỗ trợ cả **Windows 10 Home Single Language**) |
| **Python** | 3.11 – 3.13 (khuyến nghị 3.13), **bắt buộc tick `Add python.exe to PATH`** khi cài | 3.11 – 3.13 (khuyến nghị 3.13), **bắt buộc tick `Add python.exe to PATH`** khi cài |
| **Tài khoản Windows** | Quyền Administrator lúc cài đặt & mở Firewall | 1 tài khoản **Administrator** (chỉ phụ huynh biết mật khẩu, dùng để cài) + 1 tài khoản **Standard User** riêng cho trẻ |
| **Mạng** | Cùng mạng LAN/Wi-Fi với máy trẻ; cấu hình mạng chế độ **Private**; router **không** bật *AP/Client Isolation* | Cùng mạng LAN/Wi-Fi với máy phụ huynh |
| **Cổng sử dụng** | TCP `8000` (HTTPS + WebSocket) | UDP/TCP `53` cục bộ (`127.0.0.1` và `::1`) cho DNS Proxy |

Kiểm tra nhanh Python trên cả hai máy bằng PowerShell:

```powershell
py --version
```

Nếu báo lỗi chưa cài Python, tải bản cài đặt chính thức cho Windows (64-bit) tại https://www.python.org/downloads/windows/ và nhớ chọn **Add python.exe to PATH** ở màn hình đầu tiên.

---

## PHẦN A — CÀI ĐẶT TRÊN MÁY PHỤ HUYNH (SERVER & DASHBOARD)

Thực hiện tất cả các lệnh bên dưới trong **PowerShell mở bằng quyền Administrator** (*Run as administrator*).

### Bước A1. Giải nén hoặc clone mã nguồn

Đặt mã nguồn vào một thư mục cố định, ngắn gọn, không dấu tiếng Việt, ví dụ:

```text
D:\OpenGuardKids-v2\openguard-kids
```

Chuyển vào thư mục gốc dự án:

```powershell
Set-Location D:\OpenGuardKids-v2\openguard-kids
```

### Bước A2. Tạo môi trường ảo Python và cài thư viện Server

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\pip install -r server\requirements.txt
```

### Bước A3. Tạo Khóa chủ (`OGK_MASTER_KEY`) — làm MỘT lần, lưu cố định mãi mãi

Khóa chủ dùng để mã hóa khóa ký chính sách của từng thiết bị đã ghép đôi trong cơ sở dữ liệu. **Nếu đổi khóa chủ sau khi đã ghép đôi máy trẻ, các máy đó sẽ không xác thực được chính sách và bắt buộc phải ghép đôi lại.**

```powershell
.\.venv\Scripts\python -c "import base64,secrets; print(base64.b64encode(secrets.token_bytes(32)).decode())"
```

Sao chép chuỗi in ra và lưu vào nơi an toàn (trình quản lý mật khẩu). **Tuyệt đối không đưa khóa này lên GitHub hoặc chia sẻ ra ngoài.**

### Bước A4. Xem IP LAN và tạo chứng chỉ TLS tự ký

1. Xem địa chỉ IPv4 LAN của máy phụ huynh:

```powershell
ipconfig
```

Tìm dòng `IPv4 Address` của card mạng đang dùng (Wi-Fi hoặc Ethernet), ví dụ `192.168.1.10`.

> **Khuyến nghị quan trọng:** Truy cập trang quản trị router Wi-Fi và bật **DHCP Reservation / Static IP** để gán cố định địa chỉ IP LAN này cho máy phụ huynh. Nếu IP LAN đổi, cần tạo lại chứng chỉ TLS và ghép đôi lại máy trẻ.

2. Tạo cặp chứng chỉ TLS trong thư mục `certs\` (thay `192.168.1.10` bằng IP LAN thật của máy phụ huynh):

```powershell
.\.venv\Scripts\python scripts\make_cert.py --host 127.0.0.1 --host 192.168.1.10
```

Lệnh sẽ tạo ra:
- `certs\server-cert.pem` (chứng chỉ công khai)
- `certs\server-key.pem` (khóa riêng tư — không chia sẻ)
- In ra dòng **`SHA-256 fingerprint: <64 ký tự hex>`**. Hãy lưu lại chuỗi 64 ký tự này để đối chiếu khi ghép đôi máy trẻ ở Phần B.

### Bước A5. Chuyển mạng sang Private và mở Windows Firewall

1. Kiểm tra chế độ mạng hiện tại:

```powershell
Get-NetConnectionProfile
```

Nếu cột `NetworkCategory` đang là `Public`, đổi sang `Private` (thay `"Wi-Fi"` bằng tên `InterfaceAlias` thực tế như `"Ethernet"` nếu dùng dây mạng):

```powershell
Set-NetConnectionProfile -InterfaceAlias "Wi-Fi" -NetworkCategory Private
```

2. Mở cổng TCP `8000` cho mạng nội bộ Private:

```powershell
New-NetFirewallRule -DisplayName "OpenGuard Kids Server" -Direction Inbound `
  -Protocol TCP -LocalPort 8000 -Action Allow -Profile Private
```

3. **Kiểm tra và gỡ bẫy rule BLOCK `python.exe` (rất hay gặp trên Windows):**
   Nếu trước đây từng bấm *Cancel* ở hộp thoại Windows Defender Firewall, Windows sẽ tự tạo rule **Block** cho `python.exe`, và rule Block luôn **thắng** rule Allow cổng 8000. Chạy lệnh sau để dọn sạch nếu có:

```powershell
Get-NetFirewallRule -Direction Inbound -Action Block |
  Where-Object { $_.DisplayName -eq 'python.exe' } |
  Remove-NetFirewallRule
```

### Bước A6. Tạo tệp khởi chạy `chay-server.ps1` và chạy Server

1. Tạo bản sao từ tệp mẫu (tệp `chay-server.ps1` đã nằm trong `.gitignore` nên không bị đẩy lên Git):

```powershell
Copy-Item .\chay-server.example.ps1 .\chay-server.ps1
notepad .\chay-server.ps1
```

2. Trong Notepad, thay `<DAN_KHOA_CHU_32_BYTES_BASE64_CUA_BAN_VAO_DAY>` bằng khóa chủ đã tạo ở **Bước A3**, rồi lưu tệp lại.

3. Khởi chạy Server:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\chay-server.ps1
```

Khi thấy dòng `Uvicorn running on https://0.0.0.0:8000`, Server đã sẵn sàng. Giữ nguyên cửa sổ PowerShell này trong suốt quá trình vận hành (nhấn `Ctrl+C` khi muốn tắt Server).

### Bước A7. Đăng nhập Dashboard, đổi mật khẩu và tạo hồ sơ trẻ

1. Mở trình duyệt trên máy phụ huynh và truy cập:
   ```text
   https://127.0.0.1:8000
   ```
   *(Phụ huynh cũng có thể mở trên điện thoại cùng Wi-Fi tại `https://<IP-LAN-máy-phụ-huynh>:8000`.)*

2. Trình duyệt sẽ hiển thị cảnh báo chứng chỉ tự ký (*Your connection is not private*). Chọn **Advanced → Proceed** (đây là chứng chỉ nội bộ gia đình do chính bạn tạo ở Bước A4).

3. Đăng nhập lần đầu bằng tài khoản demo tự khởi tạo:
   - **Email:** `demo@ogk.local`
   - **Mật khẩu:** `Demo12345!`

4. **Các việc cần làm ngay trên Dashboard:**
   - Vào mục **Bảo mật tài khoản**: đổi mật khẩu mạnh (≥ 10 ký tự) hoặc tạo tài khoản phụ huynh mới ở tab **Đăng ký**, khuyến nghị bật xác thực 2 bước **TOTP (2FA)**.
   - Vào mục **Trẻ & thiết bị**: tạo hồ sơ cho trẻ (nhập **Tên** và **Ngày sinh** — độ tuổi quyết định bộ luật chặn web mặc định cho nhóm 6–11 tuổi hoặc 12–15 tuổi).
   - Kiểm tra mục **SHA-256 chứng chỉ server** hiển thị trên Dashboard: chuỗi 64 ký tự phải **trùng khớp hoàn toàn** với fingerprint in ra ở **Bước A4**. Nếu trống, kiểm tra lại biến `$env:OGK_TLS_CERT` trong `chay-server.ps1`.

### Bước A8. Kiểm tra kết nối LAN từ máy trẻ (trước khi cài Agent)

Sang **máy trẻ**, mở PowerShell và chạy (thay bằng IP LAN thật của máy phụ huynh):

```powershell
Test-NetConnection 192.168.1.10 -Port 8000
```

Bắt buộc dòng cuối phải báo **`TcpTestSucceeded : True`** mới chuyển sang Phần B.
Nếu ra `False`, kiểm tra lần lượt: hai máy cùng Wi-Fi chưa → Server đang chạy chưa → profile mạng máy phụ huynh đã `Private` chưa → còn rule BLOCK `python.exe` ở Bước A5 không → router có bật *AP/Client Isolation* không.

---

## PHẦN B — CÀI ĐẶT TRÊN MÁY TRẺ (AGENT, TRAY UI & LỌC DNS)

Thực hiện trên **máy tính của trẻ** bằng tài khoản **Administrator** của phụ huynh. Mở **PowerShell (Run as administrator)** cho các bước cài đặt.

### Bước B1. Chuẩn bị tài khoản Windows Standard User cho trẻ

1. Tài khoản trẻ sử dụng hằng ngày **bắt buộc phải là Standard User** (không thuộc nhóm *Administrators*), nếu không trẻ có thể tự dừng dịch vụ hoặc gỡ Agent.
   - Tạo tài khoản chuẩn trong Windows: *Settings → Accounts → Family & other users → Add someone else to this PC → I don't have this person's sign-in information → Add a user without a Microsoft account* (khuyến nghị dùng Local Account để tên tài khoản rõ ràng), đảm bảo loại tài khoản là **Standard User**.
   - Đặt mật khẩu cho mọi tài khoản Administrator / người lớn trên máy và đảm bảo tài khoản **Guest** đang tắt.
2. Lấy **chính xác tên tài khoản cục bộ** của trẻ bằng lệnh:

```powershell
Get-LocalUser | Where-Object { $_.Enabled } | Select-Object Name, FullName
```

*(Lưu ý trên Windows 10 Home Single Language dùng Microsoft Account: tên cột `Name` có thể chỉ gồm 5 ký tự đầu của email và khác với tên hiển thị `FullName`. Luôn dùng giá trị ở cột `Name`, hoặc đăng nhập thử tài khoản trẻ rồi gõ `whoami` — lấy phần đứng sau dấu `\`.)*

### Bước B2. Đặt mã nguồn ngoài thư mục `C:\Users\`

Giải nén hoặc chép mã nguồn vào thư mục gốc ổ C (không đặt trong `Desktop`, `Downloads` hay `C:\Users\<Admin>\` vì tài khoản Standard của trẻ sẽ không đọc được để chạy Tray UI):

```text
C:\OpenGuardKids-v2
```

Đảm bảo bên trong `C:\OpenGuardKids-v2` chứa trực tiếp các thư mục `agent\`, `shared\`, `scripts\`, `tools\`. Chuyển vào thư mục này trong PowerShell Administrator:

```powershell
Set-Location C:\OpenGuardKids-v2
```

### Bước B3. Tạo môi trường ảo và cài thư viện Agent

```powershell
py -m venv .venv
.\.venv\Scripts\python -m pip install --upgrade pip
.\.venv\Scripts\pip install -r agent\requirements.txt
```

### Bước B4. Tải WinSW (v2.12.0) để đóng gói Windows Service

Repo mã nguồn không chứa tệp thực thi `.exe`. Tải bản WinSW đã kiểm chứng để bọc Agent thành Windows Service ổn định:

1. Tải `WinSW.NET461.exe` bản **v2.12.0** tại:
   https://github.com/winsw/winsw/releases/tag/v2.12.0
2. Kiểm tra mã băm SHA-256 trên PowerShell:

```powershell
Get-FileHash "$env:USERPROFILE\Downloads\WinSW.NET461.exe" -Algorithm SHA256
```

Đảm bảo giá trị Hash khớp chính xác:
```text
b5066b7bbdfba1293e5d15cda3caaea88fbeab35bd5b38c41c913d492aadfc4f
```

3. Chép và đổi tên tệp vào thư mục `tools\`:

```powershell
Copy-Item "$env:USERPROFILE\Downloads\WinSW.NET461.exe" "C:\OpenGuardKids-v2\tools\ogk-service-host.exe"
```

### Bước B5. Tạo mã ghép đôi 8 ký tự trên máy phụ huynh

Trên Dashboard máy phụ huynh: chọn đúng hồ sơ trẻ vừa tạo → bấm **Tạo mã ghép đôi**.
Mã gồm 8 ký tự, **chỉ có hiệu lực 10 phút** và dùng được đúng 1 lần — chuyển sang Bước B6 ngay.

### Bước B6. Ghép đôi máy trẻ với Server (`enroll.py`)

Trên máy trẻ (PowerShell Administrator tại `C:\OpenGuardKids-v2`):

```powershell
.\.venv\Scripts\python agent\enroll.py
```

Nhập lần lượt theo hướng dẫn trên màn hình:
- **Địa chỉ server:** `https://<IP-LAN-máy-phụ-huynh>:8000` (ví dụ `https://192.168.1.10:8000`)
- **SHA-256 chứng chỉ server:** dán chuỗi 64 ký tự từ Bước A4 / Dashboard *(hoặc để trống để chương trình lấy chứng chỉ từ server rồi in ra cho bạn đối chiếu và gõ `y` xác nhận TOFU)*
- **Mã ghép đôi 8 ký tự:** nhập mã vừa tạo ở Bước B5
- **Tên máy của trẻ:** đặt tên dễ nhớ (ví dụ `Laptop-Be-An`)

Thành công khi màn hình in **`Ghép đôi thành công.`** kèm `device_id`. Cấu hình và khóa thiết bị đã được lưu bảo mật tại `C:\ProgramData\OpenGuardKids\config.json`.

### Bước B7. Chạy thử nhanh ở chế độ Console (kiểm tra trước khi cài Service)

1. Ở cửa sổ PowerShell Administrator hiện tại, chạy Agent ở chế độ console:

```powershell
.\.venv\Scripts\python agent\service.py --console
```

2. Mở thêm một cửa sổ PowerShell thứ hai tại `C:\OpenGuardKids-v2` và chạy Tray UI:

```powershell
.\.venv\Scripts\python agent\tray.py
```

3. Kiểm tra: biểu tượng đồng hồ OpenGuard Kids màu xanh xuất hiện ở khay hệ thống (góc dưới bên phải màn hình); nhấp đúp mở cửa sổ **"Thời gian còn lại"** thấy đúng tên trẻ và hạn mức ngày.
4. Đạt yêu cầu → nhấn `Ctrl+C` ở cửa sổ console và đóng Tray lại để sang Bước B8.

### Bước B8. Cài Windows Service, siết quyền NTFS ACL và đăng ký tự chạy Tray

Chạy lệnh sau bằng PowerShell **Administrator** (thay `<TenTaiKhoanTre>` bằng tên cục bộ `Name` lấy ở Bước B1):

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\install_agent.ps1 -ChildUser <TenTaiKhoanTre>
```

Script `install_agent.ps1` thực hiện công khai và tự động toàn bộ các bước sau:
1. Tạo `C:\ProgramData\OpenGuardKids` với NTFS ACL chuẩn SID: chỉ `SYSTEM` và `Administrators` có quyền đọc/ghi bí mật; riêng thư mục con `tray\` cho phép `Users` đọc để Tray kết nối IPC.
2. Siết ACL thư mục `C:\OpenGuardKids-v2`: tài khoản của trẻ chỉ được đọc/chạy (`RX`), không thể sửa mã nguồn.
3. Ghi `child_windows_user` vào `config.json` để Watchdog nhận biết đúng phiên đăng nhập của trẻ qua Windows Terminal Services (WTS).
4. Cài và khởi động Windows Service **`OpenGuardKidsAgent`** qua WinSW (tự khởi động cùng Windows, tự khởi động lại sau 5s / 15s / 60s nếu gặp sự cố).
5. Đăng ký Scheduled Task **`OpenGuardKidsTray`** để tự động khởi chạy `pythonw.exe agent\tray.py` ngay khi tài khoản của trẻ đăng nhập (hỗ trợ chạy khi laptop dùng pin, tài khoản Standard không tự xóa được).

Kiểm tra ngay kết quả:

```powershell
Get-Service OpenGuardKidsAgent
Get-ScheduledTask -TaskName OpenGuardKidsTray
```

Yêu cầu: `OpenGuardKidsAgent` có trạng thái **`Running`** và Scheduled Task **`OpenGuardKidsTray`** ở trạng thái **`Ready`**.

**Kiểm tra trong phiên của trẻ:** Đăng xuất (Sign out) tài khoản Admin → đăng nhập vào **tài khoản Standard của trẻ** → chờ vài giây và kiểm tra biểu tượng OpenGuard Kids tự xuất hiện ở khay hệ thống (nếu bị thu gọn trong mũi tên `^`, kéo ra thanh tác vụ để trẻ luôn nhìn thấy).

### Bước B9. Bật lọc web DNS hai họ IPv4 & IPv6 (làm CUỐI CÙNG)

Chỉ thực hiện bước này **sau khi đã thấy Service `Running` và biểu tượng Tray hiện ổn định trong phiên của trẻ**.

Mở PowerShell **Administrator** tại `C:\OpenGuardKids-v2` và chạy:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
.\scripts\set_dns.ps1
```

Script tự kiểm tra `OpenGuardKidsAgent` đang chạy, đồng thời gán cả DNS **IPv4 (`127.0.0.1`)** và **IPv6 (`::1`)** cho mọi card mạng đang kết nối và xóa DNS cache (ngăn trình duyệt đi vòng qua DNS IPv6 `fe80::1` của router).

> **Khuyến nghị trên trình duyệt máy trẻ (Chrome / Edge / Firefox):** Tắt tùy chọn **Use Secure DNS / DNS over HTTPS** trong phần Cài đặt bảo mật của trình duyệt. Agent đã tự chặn các tên miền DoH phổ biến, nhưng tắt thêm trên trình duyệt giúp tránh trường hợp trình duyệt gọi thẳng địa chỉ IP cứng như `1.1.1.1` hoặc `8.8.8.8`.

### Bước B10. Nghiệm thu 8 hạng mục trên máy trẻ

Đăng nhập vào tài khoản Standard của trẻ và kiểm tra nhanh:

| STT | Hạng mục kiểm tra | Kết quả đạt |
|---:|---|---|
| 1 | Dùng máy 2–3 phút, mở cửa sổ Tray **"Thời gian còn lại"** | Số phút đã dùng tăng chính xác; cửa sổ tự làm mới mỗi 5 giây |
| 2 | Để máy yên trên 10 phút không chạm chuột/phím | Chỉ tính khoảng 5 phút đầu rồi dừng đếm (quy tắc idle ≥ 5 phút) |
| 3 | Trên Dashboard giảm hạn mức hôm nay bằng số phút đã dùng | Tray cảnh báo và **khóa màn hình thật** sau thời gian ân hạn (~60 giây) |
| 4 | Từ Tray bấm **"Xin thêm giờ"** (+15 phút) → phụ huynh bấm Duyệt trên Dashboard | Hạn mức trên Tray tự tăng thêm +15 phút ngay lập tức qua WebSocket |
| 5 | Thêm luật chặn `notepad.exe` trên Dashboard → trẻ mở Notepad | Notepad tự đóng kèm hộp thoại giải thích lý do, người đặt luật và nút **"Báo chặn nhầm"** |
| 6 | Với trẻ 6–11 tuổi: mở tab mới vào `youtube.com` và `youtubekids.com` | `youtube.com` bị chặn ở tầng DNS kèm thông báo rõ lý do; `youtubekids.com` truy cập bình thường |
| 7 | Mở một trang học tập/tin tức → mở **"Hôm nay em đã dùng gì"** và xem Báo cáo trên Dashboard | Hai bên hiển thị cùng số liệu; các tiến trình và tên miền chạy ngầm của Windows/Intel/Microsoft/ESET không làm nhiễu Top 10 |
| 8 | Nhấn nút **"Khóa ngay"** trên Dashboard | Màn hình máy trẻ khóa tức thời trong vài giây |

---

## PHẦN C — VẬN HÀNH, CẬP NHẬT, SAO LƯU VÀ GỠ CÀI ĐẶT

### 1. Vận hành hằng ngày

- **Bật Server:** Chạy `.\chay-server.ps1` trên máy phụ huynh. Khi máy phụ huynh tắt, máy trẻ vẫn hoạt động hoàn toàn bình thường theo chính sách đã ký lưu cục bộ (đệm sự kiện và tự đồng bộ lại khi Server bật trở lại).
- **Chính sách ngoại tuyến dài ngày (fail-closed → fail-open có kiểm soát):** Trong 7 ngày đầu mất kết nối Server, Agent áp nguyên hạn mức và lịch; quá 7 ngày liên tiếp, Agent tự nới phần khóa giờ/lịch để tránh khóa máy ngoài ý muốn (vẫn giữ nguyên chặn nhóm web không phù hợp và danh sách miễn chặn `.gov.vn`, `.edu.vn`, `tongdai111.vn`) đồng thời hiển thị thông báo rõ trên Tray.
- **Mở Dashboard từ điện thoại:** Kết nối điện thoại vào cùng mạng Wi-Fi gia đình và truy cập `https://<IP-LAN-máy-phụ-huynh>:8000`.

### 2. Cập nhật mã nguồn mới mà KHÔNG cần ghép đôi lại

Khi kéo bản cập nhật mới từ Git (`git pull`) hoặc chép mã nguồn mới:

- **Trên máy phụ huynh:**
  1. Dừng Server (`Ctrl+C`).
  2. Cập nhật mã nguồn (giữ nguyên `server\ogk.db`, `certs\`, `chay-server.ps1`).
  3. Chạy lại `.\chay-server.ps1` (Server tự chạy migration CSDL nếu có cột mới).
- **Trên máy trẻ (PowerShell Administrator):**
  1. Dừng dịch vụ tạm thời: `Stop-Service OpenGuardKidsAgent` (nếu đang bật lọc DNS và cần mạng để tải code, chạy `.\scripts\reset_dns.ps1` trước).
  2. Cập nhật mã nguồn trong `C:\OpenGuardKids-v2` (giữ nguyên `C:\ProgramData\OpenGuardKids\config.json` và `tools\ogk-service-host.exe`).
  3. Khởi động lại dịch vụ: `Start-Service OpenGuardKidsAgent` (và chạy lại `.\scripts\set_dns.ps1` nếu vừa reset DNS). Đăng xuất/đăng nhập lại tài khoản trẻ để nạp phiên bản Tray mới.

### 3. Chạy bộ kiểm thử tự động (dành cho phát triển / kiểm chứng)

Trên máy đã cài cả `server\requirements.txt`, `agent\requirements.txt` và `pytest httpx`:

```powershell
.\.venv\Scripts\pip install pytest httpx
.\.venv\Scripts\python -m pytest tests\ -v
.\.venv\Scripts\python scripts\e2e_round2.py
.\.venv\Scripts\python scripts\acceptance_round3.py
```

### 4. Sao lưu và khôi phục dữ liệu

- **Sao lưu:** Tắt Server (`Ctrl+C`), sau đó sao lưu 3 thành phần: tệp `server\ogk.db`, thư mục `certs\`, và khóa chủ `OGK_MASTER_KEY`.
- **Khôi phục:** Chép lại `server\ogk.db` và `certs\` vào đúng vị trí, đặt lại đúng `OGK_MASTER_KEY` cũ rồi chạy `.\chay-server.ps1`.
- **Dọn dữ liệu thử nghiệm:** Tắt Server rồi chạy:
  ```powershell
  .\.venv\Scripts\python scripts\cleanup_test_data.py --device <id> --demo-child
  ```

### 5. Khôi phục DNS khẩn cấp và Gỡ cài đặt hoàn toàn

- **Tạm tắt lọc DNS / khôi phục mạng ngay lập tức trên máy trẻ (PowerShell Administrator):**
  ```powershell
  .\scripts\reset_dns.ps1
  ```
- **Gỡ cài đặt Agent hoàn toàn trên máy trẻ (PowerShell Administrator):**
  1. Chạy script gỡ (tự động khôi phục DNS về tự động, xóa Scheduled Task `OpenGuardKidsTray`, dừng Tray và gỡ Windows Service `OpenGuardKidsAgent`):
     ```powershell
     Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force
     .\scripts\uninstall_agent.ps1
     ```
  2. *(Tùy chọn)* Xóa hoàn toàn dữ liệu cấu hình cục bộ và mã nguồn:
     ```powershell
     Remove-Item -Recurse -Force C:\ProgramData\OpenGuardKids
     Remove-Item -Recurse -Force C:\OpenGuardKids-v2
     ```
  3. Trên Dashboard máy phụ huynh, bấm **Thu hồi thiết bị** (hoặc **Xóa dữ liệu của trẻ** nếu không sử dụng nữa).
- **Gỡ Server trên máy phụ huynh:** Tắt Server (`Ctrl+C`), xóa rule Firewall bằng `Remove-NetFirewallRule -DisplayName "OpenGuard Kids Server"` và xóa thư mục dự án.

---

## PHẦN D — XỬ LÝ SỰ CỐ THƯỜNG GẶP

| Triệu chứng | Nguyên nhân & Cách khắc phục |
|---|---|
| `Test-NetConnection` từ máy trẻ báo `False` | Kiểm tra hai máy cùng mạng Wi-Fi chưa; mạng máy phụ huynh đã chuyển sang `Private` chưa; kiểm tra và xóa rule Firewall **BLOCK `python.exe`** ở Bước A5; kiểm tra router có bật *AP/Client Isolation* không. |
| Lỗi `cannot be loaded because running scripts is disabled` khi chạy `.ps1` | Chạy `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass -Force` trong cùng cửa sổ PowerShell rồi chạy lại script. |
| Lỗi `Khong thay tai khoan Windows` khi chạy `install_agent.ps1` | Chạy `Get-LocalUser` để lấy chính xác tên tài khoản cục bộ (`Name`), không dùng tên hiển thị dài của Microsoft Account. |
| Service không cài được, báo thiếu `tools\ogk-service-host.exe` | Chưa tải và đặt WinSW v2.12.0 vào `tools\ogk-service-host.exe` theo Bước B4. |
| Đăng nhập tài khoản trẻ nhưng không thấy biểu tượng khay | Kiểm tra mã nguồn có bị đặt nhầm trong `C:\Users\<Admin>\` hay không (phải đặt ở `C:\OpenGuardKids-v2`); kiểm tra `Get-Service OpenGuardKidsAgent` đang `Running`; xem log lỗi tại `C:\ProgramData\OpenGuardKids\ogk-service-host.*.log`. |
| Vào web bình thường nhưng không bị chặn tên miền | Chưa chạy `.\scripts\set_dns.ps1` (hoặc thiếu DNS IPv6 `::1` nên rò qua `fe80::1`); hoặc trình duyệt đang bật *Use Secure DNS (DoH)* trỏ thẳng IP. |
| Máy trẻ mất hẳn mạng sau khi tắt Tray hoặc Service | Theo nguyên tắc minh bạch (NT1), nếu Tray bị tắt quá 60 giây, Service tự dừng kéo theo DNS Proxy dừng trong khi DNS vẫn trỏ `127.0.0.1`. Khởi động lại Service (`Start-Service OpenGuardKidsAgent`) hoặc chạy `.\scripts\reset_dns.ps1` bằng quyền Administrator để khôi phục mạng ngay. |
| Báo cáo trên Dashboard còn hiển thị tiến trình nền từ trước khi cập nhật | Khởi động lại Server (`chay-server.ps1`) — Server tự áp bộ lọc `is_system_process()` và `is_background_domain()` khi đọc báo cáo cũ. Cập nhật thêm 5 tệp phía Agent để máy trẻ ngừng ghi nhiễu mới. |
| Đổi IP LAN máy phụ huynh khiến máy trẻ báo Offline | Tạo lại chứng chỉ bằng `scripts\make_cert.py --host 127.0.0.1 --host <IP-moi>`, khởi động lại Server, sau đó chạy lại `agent\enroll.py` trên máy trẻ và khởi động lại `OpenGuardKidsAgent`. |
