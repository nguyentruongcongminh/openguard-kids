"""OGK-Agent — DNS proxy v2: lọc web tại 127.0.0.1:53 theo policy document.

- Quyết định chặn qua PolicyManager (miễn chặn NT6 thắng mọi luật).
- SafeSearch: ánh xạ truy vấn A/AAAA của các công cụ tìm kiếm sang máy chủ
  forcesafesearch bằng bản ghi CNAME (kiểm chứng được bằng nslookup).
- Sự kiện domain_query (chỉ tên miền cấp hai, gom theo 5 phút) và
  blocked_domain theo đúng lược đồ F3.
"""
import concurrent.futures
import os
import socket
import struct
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from shared.contract import is_background_domain  # noqa: E402

SAFESEARCH_MAP = {
    "google.com": "forcesafesearch.google.com",
    "www.google.com": "forcesafesearch.google.com",
    "google.com.vn": "forcesafesearch.google.com",
    "www.google.com.vn": "forcesafesearch.google.com",
    "bing.com": "strict.bing.com",
    "www.bing.com": "strict.bing.com",
    "duckduckgo.com": "safe.duckduckgo.com",
    "www.duckduckgo.com": "safe.duckduckgo.com",
    # YouTube Restricted Mode mức Strict — danh sách hostname theo tài liệu
    # chính thức của Google (support.google.com/a/answer/6214622). Google lưu
    # ý KHÔNG đặt CNAME cho youtube.com trần (có thể làm hỏng YouTube) nên
    # miền trần không có ở đây. Chỉ có hiệu lực khi phụ huynh cho phép YouTube
    # (mặc định nhóm mạng xã hội bị chặn -> NXDOMAIN thắng, kiểm chặn chạy trước).
    "www.youtube.com": "restrict.youtube.com",
    "m.youtube.com": "restrict.youtube.com",
    "youtubei.googleapis.com": "restrict.youtube.com",
    "youtube.googleapis.com": "restrict.youtube.com",
    "www.youtube-nocookie.com": "restrict.youtube.com",
}


def _norm(domain):
    d = str(domain or "").strip().lower().rstrip(".")
    return d[2:] if d.startswith("*.") else d


def parse_qname(packet):
    if len(packet) < 12:
        raise ValueError("short DNS packet")
    labels, offset, qend, jumps = [], 12, None, 0
    while True:
        if offset >= len(packet):
            raise ValueError("truncated qname")
        size = packet[offset]
        if size == 0:
            offset += 1
            if qend is None:
                qend = offset
            break
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                raise ValueError("truncated pointer")
            if qend is None:
                qend = offset + 2
            jumps += 1
            if jumps > 5:
                raise ValueError("compression loop")
            offset = ((size & 0x3F) << 8) | packet[offset + 1]
            continue
        if size & 0xC0:
            raise ValueError("bad label")
        offset += 1
        if offset + size > len(packet):
            raise ValueError("truncated label")
        labels.append(packet[offset:offset + size].decode("utf-8", "replace"))
        offset += size
        if sum(len(x) for x in labels) + len(labels) > 255:
            raise ValueError("qname too long")
    if qend is None or qend + 4 > len(packet):
        raise ValueError("truncated question")
    qtype = struct.unpack_from("!H", packet, qend)[0]
    return ".".join(labels).lower(), qtype, qend + 4


def encode_qname(domain):
    out = b""
    for label in _norm(domain).split("."):
        raw = label.encode("utf-8")
        out += bytes([len(raw)]) + raw
    return out + b"\x00"


def _response(query, rcode, answer=b"", ancount=0):
    if len(query) < 12:
        raise ValueError("short DNS packet")
    tid, flags = struct.unpack_from("!HH", query, 0)
    try:
        _, _, qend = parse_qname(query)
        question, qdcount = query[12:qend], 1
    except Exception:
        question, qdcount = b"", 0
    resp_flags = 0x8080 | (flags & 0x7800) | (flags & 0x0100) | (rcode & 0x0F)
    header = struct.pack("!HHHHHH", tid, resp_flags, qdcount, ancount, 0, 0)
    return header + question + answer


def build_nxdomain(query_packet):
    return _response(query_packet, 3)


def _servfail(query_packet):
    try:
        return _response(query_packet, 2)
    except Exception:
        tid = struct.unpack_from("!H", query_packet, 0)[0] if len(query_packet) >= 2 else 0
        return struct.pack("!HHHHHH", tid, 0x8082, 0, 0, 0, 0)


def forward(query_packet, upstream=("8.8.8.8", 53), timeout=3):
    try:
        family = socket.AF_INET6 if ":" in str(upstream[0]) else socket.AF_INET
        with socket.socket(family, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.sendto(query_packet, upstream)
            data, _ = sock.recvfrom(4096)
            return data
    except Exception:
        return _servfail(query_packet)


class UpstreamSilent(Exception):
    """Upstream không trả lời (hoặc trả gói hỏng) khi dò bản ghi SafeSearch.
    Khác với 'có trả lời nhưng không có bản ghi loại này' (copied == 0):
    trường hợp câm lặng phải trả SERVFAIL cho client, không trả NODATA —
    NODATA bị Windows cache phủ định, một lần chập mạng sẽ làm Google/
    YouTube không vào được vài phút (gợi ý review 3, F2.5)."""


def build_safesearch_response(query_packet, upstream=("8.8.8.8", 53), timeout=3):
    """Trả CNAME sang máy chủ SafeSearch + bản ghi A/AAAA của máy chủ đó."""
    domain, qtype, qend = parse_qname(query_packet)
    target = SAFESEARCH_MAP.get(_norm(domain))
    if target is None or qtype not in (1, 28):
        return None
    tid = struct.unpack_from("!H", query_packet, 0)[0]
    qclass = struct.unpack_from("!H", query_packet, qend - 2)[0]
    probe = struct.pack("!HHHHHH", tid, 0x0100, 1, 0, 0, 0) \
        + encode_qname(target) + struct.pack("!HH", qtype, qclass)
    raw = forward(probe, upstream, timeout)
    if len(raw) < 12:
        raise UpstreamSilent("upstream không trả lời")
    if struct.unpack_from("!H", raw, 2)[0] & 0xF == 2:
        # forward() biến timeout thành gói SERVFAIL cho chính probe:
        # đó là "upstream câm lặng", không phải "không có bản ghi".
        raise UpstreamSilent("upstream trả SERVFAIL")
    try:
        _, _, uqend = parse_qname(raw)
        ancount = struct.unpack_from("!H", raw, 6)[0]
    except Exception:
        raise UpstreamSilent("gói trả lời của upstream hỏng")
    # Theo RFC 1034/1035: bản ghi CNAME gắn với tên truy vấn (0xC00C -> target),
    # còn các bản ghi A/AAAA đi kèm phải mang owner name là chính target
    # (không được cùng dùng 0xC00C vì một tên miền không thể vừa có CNAME vừa
    # có A/AAAA cùng owner).
    cname_rdata = encode_qname(target)
    answers = b""
    offset = uqend
    copied = 0
    for _ in range(ancount):
        if offset + 2 > len(raw):
            break
        # tên: con trỏ 2 byte hoặc dãy nhãn kết thúc bằng 0
        if raw[offset] & 0xC0 == 0xC0:
            name_end = offset + 2
        else:
            name_end = offset
            while name_end < len(raw) and raw[name_end] != 0:
                name_end += raw[name_end] + 1
            name_end += 1
        if name_end + 10 > len(raw):
            break
        rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", raw, name_end)
        rdata = raw[name_end + 10: name_end + 10 + rdlen]
        if len(rdata) != rdlen:
            break
        offset = name_end + 10 + rdlen
        if rtype != qtype:
            continue
        answers += cname_rdata + struct.pack("!HHIH", rtype, rclass, ttl, rdlen) + rdata
        copied += 1
    if not copied:
        return None
    cname = struct.pack("!HHHIH", 0xC00C, 5, qclass, 300, len(cname_rdata)) + cname_rdata
    return _response(query_packet, 0, cname + answers, copied + 1)


class DnsProxy:
    def __init__(self, pm, bind=("127.0.0.1", 53), upstream=("8.8.8.8", 53),
                 on_event=None, max_workers: int = 16):
        self.pm = pm
        self.bind = bind
        self.upstream = upstream
        self.on_event = on_event  # fn(type, subject)
        self._max_workers = max(1, int(max_workers))
        self._sock = None
        self._thread = None
        self._pool = None
        self._stop = threading.Event()
        self._log_lock = threading.Lock()
        self._log_at: dict = {}

    def start(self):
        if self._thread is not None and self._thread.is_alive():
            return
        # Nghe ca IPv6 (::1): neu router cap DNS IPv6 (vd fe80::1) ma agent
        # chi nghe IPv4 127.0.0.1 thi Windows se phan giai thang qua router,
        # vong qua toan bo loc web (loi that tren may tre 17/11/2026).
        family = socket.AF_INET6 if ":" in str(self.bind[0]) else socket.AF_INET
        sock = socket.socket(family, socket.SOCK_DGRAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if os.name == "nt" and hasattr(socket, "SIO_UDP_CONNRESET"):
            # Windows UDP: một client đóng cổng sớm sinh ICMP Port Unreachable
            # khiến recvfrom() lần sau văng ConnectionResetError (WinError 10054).
            # Tắt báo lỗi này để vòng lặp proxy không bao giờ chết giữa chừng.
            try:
                sock.ioctl(socket.SIO_UDP_CONNRESET, False)
            except OSError:
                pass
        try:
            sock.bind(self.bind)
        except Exception:
            sock.close()
            raise
        sock.settimeout(0.5)
        self._sock = sock
        self._stop.clear()
        self._pool = concurrent.futures.ThreadPoolExecutor(
            max_workers=self._max_workers, thread_name_prefix="OGK-DNS")
        self._thread = threading.Thread(target=self._serve, args=(sock,), daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        sock, self._sock = self._sock, None
        if sock is not None:
            try:
                sock.close()
            except OSError:
                pass
        if self._thread is not None:
            self._thread.join(timeout=2)
            self._thread = None
        pool, self._pool = self._pool, None
        if pool is not None:
            try:
                pool.shutdown(wait=False, cancel_futures=True)
            except Exception:
                pass

    def decide(self, domain: str) -> str:
        return self.pm.web_decision(domain)

    def _handle_safe(self, sock, data, addr):
        try:
            self._handle(sock, data, addr)
        except Exception:
            pass

    def _serve(self, sock):
        while not self._stop.is_set():
            try:
                data, addr = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except ConnectionResetError:
                # Dự phòng WinError 10054 trên Windows UDP: không dừng proxy.
                continue
            except OSError:
                if self._stop.is_set():
                    break
                continue
            pool = self._pool
            if pool is not None:
                try:
                    pool.submit(self._handle_safe, sock, data, addr)
                except RuntimeError:
                    break
            else:
                self._handle_safe(sock, data, addr)

    def _handle(self, sock, data, addr):
        try:
            domain, qtype, _ = parse_qname(data)
        except Exception:
            self._send(sock, forward(data, self.upstream), addr)
            return
        if self.decide(domain) == "block":
            self._send(sock, build_nxdomain(data), addr)
            self._emit_throttled("blocked_domain", domain, 60)
            return
        # Bỏ qua truy vấn ngược (PTR) và tên miền hệ điều hành/cập nhật/telemetry/CDN
        # chạy ngầm (microsoft.com, windowsupdate.com, googleapis.com, gstatic.com,
        # intel.com...) để thống kê chỉ phản ánh trang web trẻ thật sự truy cập.
        if not is_background_domain(domain):
            self._emit_throttled("domain_query", domain, 300)
        if self.pm.safesearch_on() and _norm(domain) in SAFESEARCH_MAP:
            # Chrome/Edge gửi thêm truy vấn HTTPS (65) / SVCB (64) chứa ipv4hint/
            # ipv6hint trỏ thẳng IP thật của Google/YouTube, qua mặt SafeSearch.
            # Trả NODATA rỗng để trình duyệt bắt buộc phân giải A/AAAA qua CNAME ép.
            if qtype in (64, 65):
                self._send(sock, _response(data, 0), addr)
                return
            if qtype in (1, 28):
                try:
                    resp = build_safesearch_response(data, self.upstream)
                except UpstreamSilent:
                    # Upstream câm lặng: SERVFAIL (rcode 2) để client thử lại
                    # sau, không cache phủ định như NODATA.
                    self._send(sock, _response(data, 2), addr)
                    return
                if resp is not None:
                    self._send(sock, resp, addr)
                    return
                # Không dựng được trả lời SafeSearch (vd upstream không có bản
                # ghi AAAA của máy chủ SafeSearch): trả NODATA rỗng thay vì
                # chuyển tiếp truy vấn gốc — chuyển tiếp sẽ lộ địa chỉ THẬT của
                # Google/YouTube và vượt SafeSearch (thường là qua IPv6).
                # Client nhận NODATA sẽ dùng họ địa chỉ còn lại (vẫn qua CNAME ép).
                self._send(sock, _response(data, 0), addr)
                return
        self._send(sock, forward(data, self.upstream), addr)

    def _emit_throttled(self, type_: str, domain: str, window: float) -> None:
        if self.on_event is None:
            return
        key = (type_, _norm(domain))
        now = time.monotonic()
        with self._log_lock:
            if now - self._log_at.get(key, -1e18) < window:
                return
            self._log_at[key] = now
        try:
            self.on_event(type_, domain)
        except Exception:
            pass

    @staticmethod
    def _send(sock, data, addr):
        if data:
            try:
                sock.sendto(data, addr)
            except OSError:
                pass

    def __enter__(self):
        self.start()
        return self

    def __exit__(self, *exc):
        self.stop()
