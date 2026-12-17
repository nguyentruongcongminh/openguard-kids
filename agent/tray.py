"""OGK-Agent — Tray UI v2 dành cho trẻ (NT1/NT3/NT5).

- Biểu tượng khay hệ thống (pystray) LUÔN hiển thị khi agent chạy; nếu không
  tạo được biểu tượng, tray báo service qua IPC và thoát — service tự dừng
  (yêu cầu chống lạm dụng F5, không có chế độ ẩn).
- Mọi dữ liệu đi qua IPC tới service (không tự gọi server, không ghi DB).
- Cửa sổ: thời gian còn lại, "Hôm nay em đã dùng gì", Xin thêm giờ,
  Báo chặn nhầm, Nhật ký thay đổi luật của phụ huynh.
"""
import json
import os
import queue
import sys
import threading
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

try:
    from agent.client import ServerClient  # noqa: F401  (giữ tương thích import cũ)
    from agent.config import TRAY_INFO_PATH, load_tray_info
    from agent.ipc import IPCClient
except ImportError:
    from config import TRAY_INFO_PATH, load_tray_info
    from ipc import IPCClient

# Do idle/lock cua DUNG phien dang nhap nay de bao cho service qua IPC
# (session_pulse): service o session 0 khong thay duoc phien cua tre.
# Khong import duoc thi bo qua pulse - service tu lui ve cach do cuc bo.
try:
    try:
        from agent.timekeeper import foreground_pid, idle_seconds, is_locked
    except ImportError:
        from timekeeper import foreground_pid, idle_seconds, is_locked
except Exception:
    foreground_pid = None
    idle_seconds = None
    is_locked = None


# ------------------------------------------------------------------ helpers (thuần, có test)
def fmt_minutes(minutes) -> str:
    try:
        m = int(float(minutes))
    except (TypeError, ValueError):
        m = 0
    m = max(0, m)
    hours, mins = divmod(m, 60)
    return f"{hours} giờ {mins} phút" if hours else f"{mins} phút"


def status_numbers(status: dict) -> tuple[int, int, int]:
    """Trả (used_i, limit_i, rem_i) nhất quán để used_i + rem_i == limit_i."""
    try:
        used_i = max(0, int(float(status.get("used_min", 0) or 0)))
    except (TypeError, ValueError):
        used_i = 0
    try:
        limit_i = max(0, int(float(status.get("limit_min", 0) or 0)))
    except (TypeError, ValueError):
        limit_i = 0
    return used_i, limit_i, max(0, limit_i - used_i)


def status_line(status: dict) -> str:
    if status.get("paused_today"):
        return "Hôm nay phụ huynh đã tạm dừng giới hạn giờ."
    if status.get("break_left_sec", 0) > 0:
        return f"Đang trong giờ nghỉ, còn {fmt_minutes(status['break_left_sec'] / 60)}."
    # Hien thi nhat quan: cat le tung so rieng le lam da-dung + con-lai khong
    # bang han muc (vd dung 13.6/20 -> "13" va "6"). Tinh so con lai tu hai
    # so nguyen da hien thi de tong luc nao cung khop (13 + 7 = 20).
    used_i, limit_i, rem_i = status_numbers(status)
    line = (f"Hôm nay con đã dùng {fmt_minutes(used_i)} / "
            f"{fmt_minutes(limit_i)}. "
            f"Còn lại: {fmt_minutes(rem_i)}.")
    if status.get("policy_stale"):
        line += f" (Mất kết nối máy chủ {status.get('offline_days', 0)} ngày — tạm mở giới hạn giờ.)"
    return line


def _fmt_local_ts(raw) -> str:
    s = str(raw or "").strip()
    if not s:
        return ""
    try:
        if s.endswith("Z"):
            dt = datetime.fromisoformat(s[:-1]).replace(tzinfo=timezone.utc).astimezone()
            return dt.strftime("%Y-%m-%d %H:%M")
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is not None:
            return dt.astimezone().strftime("%Y-%m-%d %H:%M")
        return dt.strftime("%Y-%m-%d %H:%M")
    except Exception:
        return s[:16].replace("T", " ")


def _truncate_notify(text: str, limit: int) -> str:
    s = str(text or "")
    return s if len(s) <= limit else (s[: max(1, limit - 1)] + "…")


def today_lines(today: dict) -> list[str]:
    lines = [status_line(today),
             f"Số lần ứng dụng bị chặn: {today.get('blocks', {}).get('blocked_app', 0)}",
             f"Số lần trang web bị chặn: {today.get('blocks', {}).get('blocked_domain', 0)}"]
    if today.get("top_apps"):
        lines.append("Ứng dụng dùng nhiều nhất:")
        for item in today["top_apps"]:
            lines.append(f"  • {item['app']}: {fmt_minutes(item['minutes'])}")
    if today.get("top_domains"):
        lines.append("Trang web vào nhiều nhất:")
        for item in today["top_domains"]:
            lines.append(f"  • {item['domain']}: {item['queries']} lần")
    lines.append("Bố mẹ và con đều nhìn thấy cùng báo cáo này.")
    return lines


def week_lines(week: dict) -> list[str]:
    """Báo cáo tuần cho trẻ (NT5): từng ngày đã dùng/hạn mức + tổng tuần +
    top ứng dụng — cùng nguồn số liệu với báo cáo ngày và báo cáo phụ huynh."""
    from datetime import date as _date
    names = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"]
    lines = []
    for d in (week or {}).get("days", []):
        try:
            label = names[_date.fromisoformat(d["date"]).weekday()]
        except Exception:
            label = d.get("date", "")
        lines.append(f"{label} {d.get('date', '')}: đã dùng "
                     f"{fmt_minutes(d.get('used_min', 0))} / "
                     f"hạn mức {fmt_minutes(d.get('limit_min', 0))}")
    lines.append(f"Tổng cả tuần: {fmt_minutes((week or {}).get('total_used_min', 0))}")
    if (week or {}).get("top_apps"):
        lines.append("Ứng dụng dùng nhiều nhất tuần:")
        for item in week["top_apps"]:
            lines.append(f"  • {item['app']}: {fmt_minutes(item['minutes'])}")
    lines.append("Bố mẹ và con đều nhìn thấy cùng báo cáo này.")
    return lines


def _change_summary(old, new) -> str:
    """Tóm tắt thay đổi cũ -> mới dễ đọc cho nhật ký của trẻ (NT5):
    đào sâu vào time/web/apps, rút gọn ma trận lịch 7x48 và diễn giải
    các bản ghi lệnh/duyệt yêu cầu khi old=None."""
    if isinstance(old, dict) and isinstance(new, dict):
        parts = []
        for k in sorted(set(old) | set(new)):
            if k in ("updated_by", "issued_at", "signature", "version"):
                continue
            ov, nv = old.get(k), new.get(k)
            if ov == nv:
                continue
            if k == "time" and isinstance(ov, dict) and isinstance(nv, dict):
                for tk in sorted(set(ov) | set(nv)):
                    if ov.get(tk) == nv.get(tk):
                        continue
                    if tk == "schedule":
                        parts.append("lịch tuần 7×48 đã thay đổi")
                    else:
                        parts.append(f"{tk}: {ov.get(tk)} → {nv.get(tk)}")
            elif k == "web" and isinstance(ov, dict) and isinstance(nv, dict):
                for wk in sorted(set(ov) | set(nv)):
                    if wk == "blocked_domains" or ov.get(wk) == nv.get(wk):
                        continue
                    if wk == "rules":
                        old_r = ov.get(wk) or []
                        new_r = nv.get(wk) or []
                        old_d = {str(x.get("domain", "")) for x in old_r if isinstance(x, dict)}
                        new_d = {str(x.get("domain", "")) for x in new_r if isinstance(x, dict)}
                        added = sorted(d for d in (new_d - old_d) if d)
                        removed = sorted(d for d in (old_d - new_d) if d)
                        diff_txt = []
                        if added:
                            diff_txt.append("+" + ", ".join(added[:3]))
                        if removed:
                            diff_txt.append("-" + ", ".join(removed[:3]))
                        extra = f" ({'; '.join(diff_txt)})" if diff_txt else ""
                        parts.append(f"luật web: {len(old_r)} → {len(new_r)} mục{extra}")
                    else:
                        parts.append(f"web.{wk}: {ov.get(wk)} → {nv.get(wk)}")
            elif k == "apps" and isinstance(ov, list) and isinstance(nv, list):
                old_a = {str(x.get("name", "")) for x in ov if isinstance(x, dict)}
                new_a = {str(x.get("name", "")) for x in nv if isinstance(x, dict)}
                added = sorted(a for a in (new_a - old_a) if a)
                removed = sorted(a for a in (old_a - new_a) if a)
                diff_txt = []
                if added:
                    diff_txt.append("+" + ", ".join(added[:3]))
                if removed:
                    diff_txt.append("-" + ", ".join(removed[:3]))
                extra = f" ({'; '.join(diff_txt)})" if diff_txt else ""
                parts.append(f"luật ứng dụng: {len(ov)} → {len(nv)} mục{extra}")
            else:
                parts.append(f"{k}: {ov} → {nv}")
        return "; ".join(parts[:4])
    if isinstance(new, dict):
        cmd_names = {
            "lock_now": "Khóa máy ngay",
            "unlock": "Mở khóa",
            "grant_extra": "Cộng giờ",
            "break_15": "Cho nghỉ 15 phút",
            "pause_today": "Tạm dừng hôm nay",
            "wipe_cache": "Xóa bộ đệm dữ liệu",
        }
        if "decision" in new:
            verdict = "đồng ý" if new.get("decision") == "approved" else "từ chối"
            detail = [f"quyết định: {verdict}"]
            if new.get("subject"):
                detail.append(str(new["subject"]))
            elif new.get("minutes"):
                detail.append(f"+{new['minutes']} phút")
            if new.get("note"):
                detail.append(f"ghi chú: {new['note']}")
            return "; ".join(detail)
        if new.get("type") in cmd_names:
            label = cmd_names[new["type"]]
            payload = new.get("payload") or {}
            if new["type"] == "grant_extra" and isinstance(payload, dict) and payload.get("minutes"):
                return f"lệnh: {label} (+{payload['minutes']} phút)"
            return f"lệnh: {label}"
        if "events_deleted" in new:
            return (f"đã xóa {new.get('events_deleted', 0)} sự kiện, "
                    f"{new.get('requests_deleted', 0)} yêu cầu")
        parts = [f"{k}: {new[k]}" for k in sorted(new) if new[k] not in (None, "")]
        return "; ".join(parts[:3])
    return ""


def audit_lines(rows: list) -> list[str]:
    labels = {"policy.update": "thay đổi chính sách", "command.create": "gửi lệnh từ xa",
              "request.decide": "phản hồi yêu cầu của con", "consent.pairing": "ghép đôi thiết bị",
              "child.data_deleted": "xóa toàn bộ dữ liệu hoạt động"}
    out = []
    for r in rows or []:
        when = _fmt_local_ts(r.get("ts"))
        what = labels.get(r.get("action"), r.get("action"))
        line = f"{when} — {r.get('actor', '')} đã {what}."
        summary = _change_summary(r.get("old"), r.get("new"))
        if summary:
            line += f" ({summary})"
        if r.get("ip"):
            line += f" [từ {r['ip']}]"
        out.append(line)
    return out or ["Chưa có thay đổi nào."]


def request_lines(rows: list) -> list[str]:
    """Danh sách yêu cầu của trẻ và phản hồi của bố mẹ (NT3)."""
    st_labels = {"pending": "Đang chờ bố mẹ", "approved": "Bố mẹ đã đồng ý",
                 "rejected": "Bố mẹ chưa đồng ý"}
    out = []
    for r in rows or []:
        when = _fmt_local_ts(r.get("created_at"))
        if r.get("type") == "extra_time":
            what = f"Xin thêm {r.get('minutes') or 15} phút"
        elif r.get("type") == "false_block":
            what = f"Báo chặn nhầm: {r.get('subject') or '?'}"
        else:
            what = str(r.get("type") or "")
        verdict = st_labels.get(r.get("status"), str(r.get("status") or ""))
        line = f"{when} — {what} → {verdict}"
        if r.get("reason"):
            line += f"\n   Lý do của con: {r['reason']}"
        if r.get("decision_note"):
            line += f"\n   Phản hồi của bố mẹ: {r['decision_note']}"
        out.append(line)
    return out or ["Con chưa gửi yêu cầu nào."]


# ------------------------------------------------------------------ lõi giao tiếp IPC
class TrayCore:
    def __init__(self, cfg):
        self.cfg = cfg
        self.ipc = IPCClient(cfg.get("ipc_token", ""), info_path=TRAY_INFO_PATH)

    def _sync_token(self):
        info = load_tray_info()
        if info.get("ipc_token"):
            self.cfg = info
            self.ipc.token = info["ipc_token"]

    def call(self, method, **params):
        try:
            return self.ipc.call(method, **params)
        except Exception:
            # Nếu service vừa khởi động lại và cập nhật tray.json -> nạp lại token
            # rồi thử lại đúng 1 lần.
            self._sync_token()
            return self.ipc.call(method, **params)

    def status(self):
        return self.call("get_status")

    def today(self):
        return self.call("get_today")

    def week(self):
        return self.call("get_week")

    def notifications(self):
        return self.call("get_notifications") or []

    def send_extra_time(self, minutes, reason=""):
        return self.call("send_request", type="extra_time", minutes=int(minutes),
                         reason=reason)

    def send_false_block(self, subject, reason=""):
        return self.call("send_request", type="false_block", subject=subject,
                         reason=reason)

    def requests(self):
        return self.call("get_requests") or []

    def audit(self):
        return self.call("get_audit") or []

    def tray_ready(self, icon_ok: bool):
        try:
            return self.call("tray_ready", icon_ok=bool(icon_ok))
        except Exception:
            return None

    def session_pulse(self, idle_sec, locked, fg_pid=None):
        try:
            return self.call("session_pulse", idle_sec=idle_sec, locked=locked, fg_pid=fg_pid)
        except Exception:
            return None


def _lock_workstation() -> None:
    """Khóa phiên của trẻ từ chính phiên đó (service ở session 0 gọi
    LockWorkStation sẽ không khóa được phiên của trẻ)."""
    try:
        import ctypes
        ctypes.windll.user32.LockWorkStation()
    except Exception:
        pass


class Heartbeat:
    """Nhịp sống của tray — chạy trên LUỒNG RIÊNG, tách hẳn khỏi UI
    (review 3, CHẶN C1).

    Trước đây nhịp session_pulse nằm trong poll() của mainloop Tk, mà
    show_note lại mở hộp thoại MODAL chờ trẻ bấm OK: hộp thoại mở quá 60s
    là đứt nhịp, watchdog tưởng tray chết và dừng agent oan; note "locked"
    đến trong lúc hộp thoại khác đang mở cũng không khóa được máy.

    Thiết kế mới:
    - pulse_fn(): gửi session_pulse mỗi interval (đo idle/lock tại chỗ).
    - fetch_fn(): lấy thông báo mới từ service.
    - lock_fn(): khóa máy NGAY trong luồng này khi gặp note "locked" —
      không chờ UI; hộp thoại "Máy bị khóa" hiện sau cũng được.
    - display_fn(note): hiển thị thông báo. step() KHÔNG gọi trực tiếp:
      note được đẩy vào hàng đợi nội bộ, một luồng dispatch riêng gọi
      display_fn — nên display_fn có chặn bao lâu (hộp thoại chờ trẻ,
      Tk bận) cũng không làm đứt nhịp (review 4, N1).
    - alive_fn(): biểu tượng khay còn sống không; chết -> ngừng nhịp để
      watchdog của service phát hiện tray mất (F5.8).
    """

    def __init__(self, pulse_fn, fetch_fn, lock_fn, display_fn, alive_fn,
                 interval: float = 3.0):
        self._pulse = pulse_fn
        self._fetch = fetch_fn
        self._lock = lock_fn
        self._display = display_fn
        self._alive = alive_fn
        self.interval = interval
        self._display_queue: queue.Queue = queue.Queue()

    def step(self) -> bool:
        """Một nhịp. Trả False khi biểu tượng đã chết (ngừng hẳn)."""
        try:
            if not self._alive():
                return False
        except Exception:
            return False
        try:
            self._pulse()
        except Exception:
            pass
        try:
            notes = self._fetch() or []
        except Exception:
            notes = []
        for note in notes:
            if (note or {}).get("kind") == "locked":
                try:
                    self._lock()
                except Exception:
                    pass
            self._display_queue.put(note)
        return True

    def flush_display(self) -> None:
        """Đẩy hết note đang chờ sang display_fn (gọi từ luồng dispatch;
        test gọi trực tiếp để kiểm đồng bộ)."""
        while True:
            try:
                note = self._display_queue.get_nowait()
            except queue.Empty:
                return
            try:
                self._display(note)
            except Exception:
                pass

    def _dispatch(self, stop_event) -> None:
        while not stop_event.is_set():
            self.flush_display()
            stop_event.wait(0.05)

    def run(self, stop_event) -> None:
        threading.Thread(target=self._dispatch, args=(stop_event,),
                         daemon=True, name="OGK-TrayDisplay").start()
        while not stop_event.is_set():
            if not self.step():
                break
            stop_event.wait(self.interval)


def _icon_alive(icon) -> bool:
    """Biểu tượng khay còn sống không — qua luồng riêng của pystray.
    pystray chỉ đặt _thread SAU khi tạo xong cửa sổ khay, nên lúc mới
    khởi động _thread có thể chưa có: hàm này trả False và nơi gọi phải
    CHỜ (xem _wait_for_icon), không được kết luận icon chết ngay —
    kết luận vội là heartbeat ngừng vĩnh viễn và agent dừng oan (N2)."""
    try:
        thread = getattr(icon, "_thread", None)
        return bool(thread is not None and thread.is_alive())
    except Exception:
        return False


def _wait_for_icon(icon, timeout: float = 10.0, interval: float = 0.1) -> bool:
    """Chờ biểu tượng khay sẵn sàng (tối đa timeout giây). Máy chậm lúc
    đăng nhập có thể cần vài giây; quá hạn mà chưa lên thì coi là lỗi
    thật (tray_ready(False) -> agent tự dừng theo F5.8)."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if _icon_alive(icon):
            return True
        time.sleep(interval)
    return _icon_alive(icon)


def _make_icon_image():
    from PIL import Image, ImageDraw
    img = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(img)
    d.rounded_rectangle([4, 4, 60, 60], radius=14, fill=(37, 99, 235, 255))
    d.ellipse([18, 14, 46, 42], outline=(255, 255, 255, 255), width=3)
    d.line([32, 28, 32, 20], fill=(255, 255, 255, 255), width=3)
    d.line([32, 28, 39, 32], fill=(255, 255, 255, 255), width=3)
    d.ellipse([24, 46, 40, 54], fill=(52, 211, 153, 255))
    return img


def _acquire_single_instance_mutex():
    """Đảm bảo chỉ chạy 1 tiến trình Tray trong mỗi phiên đăng nhập Windows
    (tránh hai bản Tray tranh nhau lấy thông báo IPC)."""
    if os.name != "nt":
        return None
    try:
        import ctypes
        from ctypes import wintypes
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        k32.CreateMutexW.argtypes = [ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR]
        k32.CreateMutexW.restype = wintypes.HANDLE
        handle = k32.CreateMutexW(None, False, "Local\\OpenGuardKidsTray")
        if not handle:
            return None
        if ctypes.get_last_error() == 183:  # ERROR_ALREADY_EXISTS
            k32.CloseHandle(handle)
            return False
        return handle
    except Exception:
        return None


def _wait_for_tray_info(timeout: float = 30.0, interval: float = 0.5) -> dict:
    """Chờ service khởi động xong và ghi tray.json khi máy vừa bật lên
    (tránh race condition lúc đăng nhập Windows: Tray mở trước khi WinSW
    khởi động xong Python service -> tưởng nhầm là chưa ghép đôi)."""
    cfg = load_tray_info()
    if cfg.get("paired") and cfg.get("port"):
        return cfg
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        time.sleep(interval)
        cfg = load_tray_info()
        if cfg.get("paired") and cfg.get("port"):
            return cfg
    return cfg


# ------------------------------------------------------------------ giao diện
def run_tray() -> int:
    mutex = _acquire_single_instance_mutex()
    if mutex is False:
        return 0  # đã có một bản Tray đang chạy trong phiên này

    cfg = _wait_for_tray_info(timeout=30.0)
    core = TrayCore(cfg)
    child_name = cfg.get("child_name") or "bạn nhỏ"

    if not cfg.get("paired"):
        import tkinter as tk
        from tkinter import ttk
        root = tk.Tk()
        root.title("OpenGuard Kids — Người Bạn Đồng Hành")
        ttk.Label(root, text="Máy chưa được ghép đôi hoặc dịch vụ OpenGuard Kids chưa chạy.\n"
                             "Hãy kiểm tra dịch vụ OpenGuardKidsAgent (hoặc chạy enroll.py).",
                  padding=24, justify="left").pack()
        root.mainloop()
        return 0

    try:
        import pystray
    except Exception:
        core.tray_ready(False)
        print("Không tạo được biểu tượng khay (thiếu pystray) — đã báo service.",
              file=sys.stderr)
        return 1

    import tkinter as tk
    from tkinter import ttk

    root = tk.Tk()
    root.withdraw()
    root.title("OpenGuard Kids")
    actions: queue.Queue = queue.Queue()
    last_block_subject = {"value": ""}

    def window(title, build, size=None):
        win = tk.Toplevel(root)
        win.title(title)
        win.minsize(450, 320)
        if size:
            win.geometry(size)
        build(win)
        win.lift()
        return win

    def scrollable_body(win):
        """Khung có thanh cuộn dọc — danh sách dài không tràn khỏi màn laptop."""
        outer = ttk.Frame(win)
        outer.pack(fill="both", expand=True)
        canvas = tk.Canvas(outer, highlightthickness=0)
        vbar = ttk.Scrollbar(outer, orient="vertical", command=canvas.yview)
        inner = ttk.Frame(canvas, padding=(14, 10))
        inner_id = canvas.create_window((0, 0), window=inner, anchor="nw")
        canvas.configure(yscrollcommand=vbar.set)
        inner.bind("<Configure>", lambda _e: canvas.configure(scrollregion=canvas.bbox("all")))
        canvas.bind("<Configure>", lambda e: canvas.itemconfigure(inner_id, width=e.width))

        def _on_wheel(ev):
            try:
                canvas.yview_scroll(int(-1 * (ev.delta / 120)), "units")
            except Exception:
                pass

        canvas.bind("<MouseWheel>", _on_wheel)
        inner.bind("<MouseWheel>", _on_wheel)
        canvas.pack(side="left", fill="both", expand=True)
        vbar.pack(side="right", fill="y")
        return inner

    note_windows: dict = {}

    def show_message(title, text, key=None, report_subject=None):
        """Thông báo KHÔNG chặn (non-modal): cửa sổ thường + nút Đóng.
        Tuyệt đối không dùng messagebox ở tray — hộp thoại modal chờ bấm
        OK từng làm đứt nhịp sống của tray (CHẶN C1, review 3).
        Cùng một key thì TÁI DÙNG cửa sổ đang mở (chỉ cập nhật nội dung):
        note "locked" lặp mỗi 60s mà mỗi lần mở một cửa sổ mới thì sau
        một giờ khóa máy có ~60 cửa sổ chồng nhau (gợi ý G2, review 4)."""
        key = key or title
        existing = note_windows.get(key)
        if existing is not None:
            win, label = existing
            try:
                if win.winfo_exists():
                    label.config(text=text)
                    win.lift()
                    return win
            except Exception:
                pass

        def build(win):
            label = ttk.Label(win, text=text, padding=(16, 14), wraplength=420,
                              justify="left")
            label.pack(anchor="w")
            btns = ttk.Frame(win, padding=(14, 0, 14, 12))
            btns.pack(fill="x")
            if report_subject:
                def _go_report():
                    last_block_subject["value"] = report_subject
                    win.destroy()
                    report_block()
                ttk.Button(btns, text="Báo chặn nhầm", command=_go_report).pack(side="left")
            ttk.Button(btns, text="Đã hiểu", command=win.destroy).pack(side="right")
            note_windows[key] = (win, label)
        win = window(title, build)
        win.minsize(400, 150)
        return win

    def show_status():
        def build(win):
            ttk.Label(win, text=f"Xin chào, {child_name}", font=("Segoe UI", 14, "bold"),
                      padding=(16, 12, 16, 0)).pack(anchor="w")
            ttk.Label(win, text="Thời gian còn lại hôm nay:", padding=(16, 8, 16, 0)).pack(anchor="w")
            lbl_remain = ttk.Label(win, text="—", font=("Segoe UI", 28, "bold"),
                                   padding=(16, 0, 16, 4))
            lbl_remain.pack(anchor="w")
            bar = tk.Canvas(win, height=18, highlightthickness=0)
            bar.pack(fill="x", padx=16, pady=(2, 6))
            lbl_detail = ttk.Label(win, text="", padding=(16, 0, 16, 12), wraplength=420,
                                   justify="left")
            lbl_detail.pack(anchor="w")

            def _refresh():
                if not win.winfo_exists():
                    return
                try:
                    st = core.status()
                    used_i, limit_i, rem_i = status_numbers(st)
                    text = status_line(st)
                    if st.get("paused_today"):
                        remain = "Không giới hạn hôm nay"
                        ratio = 0.0
                    elif st.get("break_left_sec", 0) > 0:
                        remain = f"Nghỉ {fmt_minutes(st['break_left_sec'] / 60)}"
                        ratio = 0.0
                    else:
                        remain = fmt_minutes(rem_i)
                        ratio = min(1.0, used_i / limit_i) if limit_i > 0 else 1.0
                except Exception:
                    text, remain, ratio = "Chưa kết nối được với dịch vụ OpenGuard Kids.", "—", 0.0
                lbl_remain.config(text=remain)
                lbl_detail.config(text=text)
                bar.delete("all")
                w = max(200, bar.winfo_width() or 380)
                bar.create_rectangle(0, 2, w, 16, fill="#e2e8f0", outline="")
                color = "#b91c1c" if ratio >= 0.9 else ("#d97706" if ratio >= 0.75 else "#2563eb")
                if ratio > 0:
                    bar.create_rectangle(0, 2, int(w * ratio), 16, fill=color, outline="")
                win.after(5000, _refresh)

            _refresh()
        window("OpenGuard Kids — Thời gian còn lại", build, size="460x260")

    def _draw_hbar_list(parent, items, label_key, val_key, val_fmt, bar_color):
        max_v = max((float(x.get(val_key) or 0) for x in items), default=1.0) or 1.0
        for item in items:
            row = ttk.Frame(parent)
            row.pack(fill="x", pady=2)
            val = float(item.get(val_key) or 0)
            ttk.Label(row, text=f"{item.get(label_key, '')} ({val_fmt(val)})",
                      wraplength=410, justify="left").pack(anchor="w")
            c = tk.Canvas(row, height=12, highlightthickness=0)
            c.pack(fill="x", pady=(1, 3))
            c.create_rectangle(0, 1, 390, 11, fill="#e2e8f0", outline="")
            fill_w = max(4, int(390 * min(1.0, val / max_v))) if val > 0 else 0
            if fill_w:
                c.create_rectangle(0, 1, fill_w, 11, fill=bar_color, outline="")

    def show_today():
        def build(win):
            body = scrollable_body(win)
            try:
                data = core.today()
                used_i, limit_i, _rem_i = status_numbers(data)
                ttk.Label(body, text=status_line(data), font=("Segoe UI", 10, "bold"),
                          wraplength=420, justify="left").pack(anchor="w", pady=(0, 6))
                # Thanh tiến trình thời lượng sử dụng hôm nay (F3 minh họa trực quan)
                pbar = tk.Canvas(body, height=18, highlightthickness=0)
                pbar.pack(fill="x", pady=(0, 8))
                pbar.create_rectangle(0, 2, 390, 16, fill="#e2e8f0", outline="")
                ratio = min(1.0, used_i / limit_i) if limit_i > 0 else 0.0
                if ratio > 0:
                    col = "#b91c1c" if ratio >= 0.9 else ("#d97706" if ratio >= 0.75 else "#16a34a")
                    pbar.create_rectangle(0, 2, max(4, int(390 * ratio)), 16, fill=col, outline="")
                blocks = data.get("blocks") or {}
                ttk.Label(body, text=(f"Ứng dụng bị chặn: {blocks.get('blocked_app', 0)} lần   ·   "
                                      f"Trang web bị chặn: {blocks.get('blocked_domain', 0)} lần"),
                          wraplength=420, justify="left").pack(anchor="w", pady=(0, 8))
                if data.get("top_apps"):
                    ttk.Label(body, text="Ứng dụng con dùng nhiều nhất hôm nay:",
                              font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(4, 2))
                    _draw_hbar_list(body, data["top_apps"], "app", "minutes",
                                    fmt_minutes, "#2563eb")
                if data.get("top_domains"):
                    ttk.Label(body, text="Trang web con vào nhiều nhất hôm nay:",
                              font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(8, 2))
                    _draw_hbar_list(body, data["top_domains"], "domain", "queries",
                                    lambda v: f"{int(v)} lần", "#0d9488")
                ttk.Label(body, text="Bố mẹ và con đều nhìn thấy cùng báo cáo này.",
                          foreground="#475569", padding=(0, 10, 0, 4)).pack(anchor="w")
            except Exception:
                ttk.Label(body, text="Chưa kết nối được với dịch vụ OpenGuard Kids.",
                          padding=(4, 8)).pack(anchor="w")
        window("Hôm nay em đã dùng gì", build, size="480x460")

    def show_week():
        def build(win):
            body = scrollable_body(win)
            try:
                wk = core.week()
                days = wk.get("days") or []
                if days:
                    ttk.Label(body, text="Biểu đồ 7 ngày gần nhất (phút sử dụng):",
                              font=("Segoe UI", 10, "bold")).pack(anchor="w", pady=(0, 4))
                    chart = tk.Canvas(body, width=400, height=130, highlightthickness=0)
                    chart.pack(fill="x", pady=(0, 8))
                    max_m = max((float(d.get("used_min") or 0) for d in days), default=1.0) or 1.0
                    col_w = 54
                    for i, d in enumerate(days):
                        u = float(d.get("used_min") or 0)
                        h = max(3, int(85 * u / max_m)) if u > 0 else 2
                        x0 = 10 + i * col_w
                        y1 = 105
                        chart.create_rectangle(x0, y1 - h, x0 + 34, y1, fill="#2563eb", outline="")
                        chart.create_text(x0 + 17, y1 - h - 8, text=str(int(round(u))), font=("Segoe UI", 8))
                        chart.create_text(x0 + 17, y1 + 12, text=str(d.get("date", ""))[5:], font=("Segoe UI", 8))
                for line in week_lines(wk):
                    ttk.Label(body, text=line, padding=(0, 2), wraplength=420,
                              justify="left").pack(anchor="w")
            except Exception:
                ttk.Label(body, text="Chưa kết nối được với dịch vụ OpenGuard Kids.",
                          padding=(4, 8)).pack(anchor="w")
        window("Tuần này em đã dùng gì", build, size="480x480")

    def ask_extra():
        def build(win):
            minutes_var = tk.StringVar(value="15")
            ttk.Label(win, text="Số phút xin thêm:", padding=(14, 12, 14, 4)).grid(row=0, column=0, sticky="w")
            tk.OptionMenu(win, minutes_var, "15", "30", "45", "60").grid(row=0, column=1, sticky="ew", padx=10)
            ttk.Label(win, text="Lý do:", padding=(14, 6)).grid(row=1, column=0, sticky="w")
            entry = ttk.Entry(win, width=32)
            entry.grid(row=1, column=1, sticky="ew", padx=10)

            def send():
                try:
                    res = core.send_extra_time(int(minutes_var.get()), entry.get().strip())
                    msg = ("Đã gửi yêu cầu đến bố mẹ." if res and res.get("sent")
                           else "Chưa có mạng — yêu cầu đã lưu, sẽ tự gửi khi có mạng.")
                except Exception:
                    msg = "Chưa gửi được — dịch vụ agent chưa chạy?"
                win.destroy()
                show_message("Xin thêm giờ", msg)
            ttk.Button(win, text="Gửi yêu cầu", command=send).grid(
                row=2, column=0, columnspan=2, sticky="ew", padx=14, pady=12)
        window("Xin thêm giờ", build)

    def report_block():
        def build(win):
            ttk.Label(win, text="Ứng dụng/trang bị chặn:", padding=(14, 12, 14, 4)).grid(row=0, column=0, sticky="w")
            entry_subject = ttk.Entry(win, width=32)
            entry_subject.insert(0, last_block_subject["value"])
            entry_subject.grid(row=0, column=1, sticky="ew", padx=10)
            ttk.Label(win, text="Lý do con nghĩ chặn nhầm:", padding=(14, 6)).grid(row=1, column=0, sticky="w")
            entry_reason = ttk.Entry(win, width=32)
            entry_reason.grid(row=1, column=1, sticky="ew", padx=10)

            def send():
                subject = entry_subject.get().strip()
                if not subject:
                    show_message("Báo chặn nhầm", "Con hãy nhập tên ứng dụng hoặc trang web.")
                    return
                try:
                    res = core.send_false_block(subject, entry_reason.get().strip())
                    msg = ("Đã gửi báo cáo đến bố mẹ." if res and res.get("sent")
                           else "Chưa có mạng — báo cáo đã lưu, sẽ tự gửi khi có mạng.")
                except Exception:
                    msg = "Chưa gửi được — dịch vụ agent chưa chạy?"
                win.destroy()
                show_message("Báo chặn nhầm", msg)
            ttk.Button(win, text="Gửi báo cáo", command=send).grid(
                row=2, column=0, columnspan=2, sticky="ew", padx=14, pady=12)
        window("Con nghĩ bị chặn nhầm", build)

    def show_requests():
        def build(win):
            body = scrollable_body(win)
            try:
                lines = request_lines(core.requests())
            except Exception:
                lines = ["Chưa kết nối được với dịch vụ OpenGuard Kids."]
            for line in lines[:30]:
                ttk.Label(body, text=line, padding=(0, 4), wraplength=420,
                          justify="left").pack(anchor="w")
        window("Yêu cầu của con và phản hồi của bố mẹ", build, size="480x420")

    def show_audit():
        def build(win):
            body = scrollable_body(win)
            try:
                lines = audit_lines(core.audit())
            except Exception:
                lines = ["Chưa kết nối được với dịch vụ OpenGuard Kids."]
            for line in lines[:30]:
                ttk.Label(body, text=line, padding=(0, 3), wraplength=430,
                          justify="left").pack(anchor="w")
        window("Nhật ký thay đổi luật của phụ huynh", build, size="500x440")

    def show_note(note):
        # CHỈ hiển thị — việc khóa máy khi note "locked" đã do luồng
        # Heartbeat làm ngay khi nhận note (không chờ UI). Hộp thoại ở
        # đây là cửa sổ thường, không chặn mainloop và không chặn nhịp.
        kind = note.get("kind")
        subj = note.get("subject") or ""
        if subj:
            last_block_subject["value"] = subj
        titles = {"warning": "Sắp hết giờ", "blocked_app": "Ứng dụng bị chặn",
                  "blocked_domain": "Trang web bị chặn", "locked": "Máy bị khóa",
                  "agent_started": "OpenGuard Kids", "request_decided": "Phản hồi từ bố mẹ",
                  "info": "OpenGuard Kids"}
        title = titles.get(kind, "OpenGuard Kids")
        text = note.get("text", "")
        try:
            # Win32 NOTIFYICONDATAW giới hạn szInfo <= 255 ký tự, szInfoTitle <= 63:
            # cắt gọn trước khi gọi icon.notify để tránh ValueError làm mất toast.
            icon.notify(_truncate_notify(text, 250), _truncate_notify(title, 60))
        except Exception:
            pass
        if kind in ("warning", "blocked_app", "blocked_domain", "locked", "request_decided"):
            show_message(title, text, key=kind,
                         report_subject=(subj if kind in ("blocked_app", "blocked_domain") else None))

    def poll():
        # Mainloop chỉ còn việc nhẹ: thực thi thao tác từ menu khay.
        # Nhịp session_pulse + nhận thông báo đã chuyển sang luồng
        # Heartbeat riêng (CHẶN C1) — poll không bao giờ được chặn lâu.
        while True:
            try:
                action = actions.get_nowait()
            except queue.Empty:
                break
            try:
                action()
            except Exception:
                # Một thao tác lỗi (mở cửa sổ, gọi IPC...) không được giết
                # vòng poll: mất poll là mất cửa sổ cảnh báo + menu khay
                # cho cả phiên (gợi ý G-a, review 5).
                traceback.print_exc()
        root.after(500, poll)

    menu = pystray.Menu(
        pystray.MenuItem("Thời gian còn lại", lambda _i, _it: actions.put(show_status), default=True),
        pystray.MenuItem("Hôm nay em đã dùng gì", lambda _i, _it: actions.put(show_today)),
        pystray.MenuItem("Tuần này em đã dùng gì", lambda _i, _it: actions.put(show_week)),
        pystray.MenuItem("Xin thêm giờ", lambda _i, _it: actions.put(ask_extra)),
        pystray.MenuItem("Báo chặn nhầm", lambda _i, _it: actions.put(report_block)),
        pystray.MenuItem("Yêu cầu của con", lambda _i, _it: actions.put(show_requests)),
        pystray.MenuItem("Nhật ký thay đổi luật", lambda _i, _it: actions.put(show_audit)),
    )
    icon = pystray.Icon("openguard-kids", _make_icon_image(),
                        "OpenGuard Kids — Người Bạn Đồng Hành", menu)

    def _setup_icon(ic):
        for _ in range(10):
            try:
                ic.visible = True
                return
            except Exception:
                time.sleep(0.5)

    try:
        threading.Thread(target=icon.run, kwargs={"setup": _setup_icon},
                         daemon=True, name="OGK-TrayIcon").start()
        if not _wait_for_icon(icon, timeout=10.0):
            raise RuntimeError("icon thread died")
    except Exception as exc:
        core.tray_ready(False)
        print(f"Không hiển thị được biểu tượng khay: {exc} — đã báo service.", file=sys.stderr)
        return 1
    core.tray_ready(True)

    def _pulse():
        fg = foreground_pid() if foreground_pid is not None else None
        if idle_seconds is not None and is_locked is not None:
            core.session_pulse(idle_seconds(), is_locked(), fg_pid=fg)
        else:
            # Không đo được cảm biến phiên (môi trường lạ): vẫn gửi pulse
            # rỗng để giữ nhịp; service tự lùi về cách dò cục bộ.
            core.session_pulse(None, None, fg_pid=fg)

    stop_event = threading.Event()
    heartbeat = Heartbeat(
        pulse_fn=_pulse,
        fetch_fn=core.notifications,
        lock_fn=_lock_workstation,
        # Chỉ đẩy vào hàng đợi thao tác của luồng UI (queue.Queue sẵn có,
        # poll() xả mỗi 500ms): luồng nhịp TUYỆT ĐỐI không gọi Tk trực
        # tiếp — root.after từ luồng khác có thể chờ luồng chính (N1).
        display_fn=lambda note: actions.put(lambda n=note: show_note(n)),
        alive_fn=lambda: _icon_alive(icon))
    threading.Thread(target=heartbeat.run, args=(stop_event,), daemon=True,
                     name="OGK-TrayHeartbeat").start()
    root.after(500, poll)
    root.mainloop()
    stop_event.set()
    # Không còn "lời chào" tray_bye (lỗ NT1: ai có ipc_token cũng giả được).
    # Agent tự biết phiên của trẻ qua trạng thái WTS: đăng xuất -> không
    # fatal, chờ phiên kế tiếp; tray biến mất GIỮA phiên -> watchdog dừng.
    try:
        icon.stop()
    except Exception:
        pass
    return 0


def _utf8_stdio():
    # Windows: stdout/stderr theo codepage (cp1252/cp1258) — in tiếng Việt ra
    # pipe/log sẽ văng UnicodeEncodeError. Ép UTF-8 như các entry point khác.
    for _s in (sys.stdout, sys.stderr):
        try:
            _s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass


def main():
    _utf8_stdio()
    sys.exit(run_tray())


if __name__ == "__main__":
    main()
