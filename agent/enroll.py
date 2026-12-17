"""Đăng ký thiết bị OpenGuard Kids bằng MÃ GHÉP ĐÔI 8 ký tự (mục 2.3 của đề).

Phụ huynh tạo mã trên dashboard (hạn 10 phút) -> chạy lệnh này trên máy trẻ:
    python agent/enroll.py --server https://<ip-server>:8000 --code ABCD2345 --device-name "May phong be"
Token chỉ lưu vào config.json trong ProgramData, không in ra màn hình.
"""

import argparse
import os
import platform
import sys
import time

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from agent.client import device_fingerprint, fetch_cert_fingerprint, redeem_pairing
    from agent.config import save_config
except ImportError:
    from client import device_fingerprint, fetch_cert_fingerprint, redeem_pairing
    from config import save_config


def _utf8_stdio():
    # Windows: stdout/stderr theo codepage hệ thống (cp1252/cp1258) — in tiếng
    # Việt ra pipe/log sẽ văng UnicodeEncodeError (đã gặp trên máy Windows thật
    # ở dòng "Ghép đôi thành công."). Ép UTF-8, ký tự lạ thay bằng '?'.
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def _prompt(label: str, default: str = "", required: bool = True) -> str:
    suffix = f" [{default}]" if default else ""
    while True:
        val = input(f"{label}{suffix}: ").strip()
        if not val and default:
            return default
        if val or not required:
            return val
        print("Giá trị này không được để trống, vui lòng nhập lại.")


def main() -> int:
    _utf8_stdio()
    parser = argparse.ArgumentParser(description="Ghép đôi thiết bị OpenGuard Kids")
    parser.add_argument("--server", default="", help="URL server, vd: https://192.168.1.10:8000")
    parser.add_argument("--code", default="", help="Mã ghép đôi 8 ký tự từ dashboard phụ huynh")
    parser.add_argument("--device-name", default="", help="Tên thiết bị, vd: May phong be")
    parser.add_argument("--cert-fingerprint", default="",
                        help="SHA-256 chứng chỉ server (phụ huynh đọc trên dashboard) — "
                             "agent sẽ ghim chứng chỉ này; bỏ trống = xác nhận lần đầu (TOFU)")
    args = parser.parse_args()

    interactive = not (args.server and args.code and args.device_name)
    if interactive:
        print("=== Ghép đôi máy của trẻ với OGK-Server ===")
    server = (args.server or _prompt("Địa chỉ server (vd https://192.168.1.36:8000)")).rstrip("/")
    cert_fp = (args.cert_fingerprint or "").strip().lower()
    if interactive and not cert_fp and server.startswith("https://"):
        cert_fp = _prompt(
            "SHA-256 chứng chỉ server (xem trên dashboard; để trống để kiểm tra trực tiếp)",
            required=False,
        ).lower()
    code = (args.code or _prompt("Mã ghép đôi 8 ký tự (tạo trên dashboard)")).strip().upper()
    device_name = args.device_name or _prompt("Tên máy của trẻ", default=platform.node() or "May cua be")

    if server.startswith("https://") and not cert_fp:
        try:
            probed = fetch_cert_fingerprint(server)
        except Exception as exc:
            print(f"Không kết nối được TLS tới server: {exc}", file=sys.stderr)
            return 1
        print(f"Server gửi chứng chỉ có SHA-256: {probed}")
        if interactive:
            ans = input("Đối chiếu với dashboard phụ huynh — chấp nhận chứng chỉ này? (y/N): ").strip().lower()
            if ans != "y":
                print("Đã hủy ghép đôi do chưa xác nhận chứng chỉ.", file=sys.stderr)
                return 1
        cert_fp = probed

    try:
        data = redeem_pairing(server, code, device_name, device_fingerprint(),
                              cert_fingerprint=cert_fp)
    except Exception as exc:
        print(f"Ghép đôi thất bại: {exc}", file=sys.stderr)
        print("Kiểm tra: mã còn hạn 10 phút và chưa dùng? Địa chỉ server và fingerprint đúng chưa?",
              file=sys.stderr)
        return 1

    save_config({
        "server_url": server,
        "device_id": data["device_id"],
        "child_id": data["child_id"],
        "child_name": data.get("child_name") or "",
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "access_expires_at": time.time() + float(data.get("access_expires_in", 900)),
        "policy_key": data["policy_key"],
        "cert_fingerprint": cert_fp or data.get("server_cert_fingerprint") or "",
    })
    print("Ghép đôi thành công.")
    print(f"device_id: {data['device_id']}")
    if data.get("child_name"):
        print(f"child_name: {data['child_name']}")
    print("Token và khóa chính sách đã lưu vào config.json (không hiển thị).")
    return 0


if __name__ == "__main__":
    sys.exit(main())
