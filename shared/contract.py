"""OpenGuard Kids — hợp đồng dữ liệu dùng chung server/agent (nguồn sự thật duy nhất).

Mọi JSON trao đổi giữa OGK-Server và OGK-Agent đều định nghĩa tại đây:
- Tài liệu chính sách (policy document) có phiên bản + chữ ký HMAC.
- Lược đồ sự kiện khóa cứng theo mục F3 của đề.
- Lịch tuần 7x48, phân loại miền, danh sách miễn chặn vĩnh viễn (NT6).
"""
from __future__ import annotations

import hashlib
import hmac
import json
import re
from datetime import date, datetime

# ---------------------------------------------------------------- hằng số
DOMAIN_CATEGORIES = (
    "giao_duc",        # giáo dục
    "giai_tri",        # giải trí phù hợp lứa tuổi
    "mang_xa_hoi",     # mạng xã hội
    "tro_choi",        # trò chơi trực tuyến
    "khong_phu_hop",   # không phù hợp lứa tuổi
    "chua_phan_loai",  # chưa phân loại
)
# Chính sách mặc định cho trẻ 6-11 tuổi (theo đề).
DEFAULT_CATEGORY_POLICY = {
    "giao_duc": "allow",
    "giai_tri": "allow",
    "mang_xa_hoi": "block",
    "tro_choi": "block",
    "khong_phu_hop": "block",
    "chua_phan_loai": "allow",
}
AGE_GROUP_CATEGORY_POLICY = {
    "6-11": dict(DEFAULT_CATEGORY_POLICY),
    "12-15": {
        "giao_duc": "allow",
        "giai_tri": "allow",
        "mang_xa_hoi": "block",
        "tro_choi": "allow",
        "khong_phu_hop": "block",
        "chua_phan_loai": "allow",
    },
    "16+": {
        "giao_duc": "allow",
        "giai_tri": "allow",
        "mang_xa_hoi": "allow",
        "tro_choi": "allow",
        "khong_phu_hop": "block",
        "chua_phan_loai": "allow",
    },
}
AGE_GROUP_DEFAULTS = {
    "6-11": {
        "quota_weekday_min": 90,
        "quota_weekend_min": 150,
        "group_budgets_min": {"hoc_tap": None, "giai_tri": 60, "game": 45, "khac": None},
    },
    "12-15": {
        "quota_weekday_min": 120,
        "quota_weekend_min": 180,
        "group_budgets_min": {"hoc_tap": None, "giai_tri": 90, "game": 60, "khac": None},
    },
    "16+": {
        "quota_weekday_min": 150,
        "quota_weekend_min": 240,
        "group_budgets_min": {"hoc_tap": None, "giai_tri": 120, "game": 90, "khac": None},
    },
}
APP_CATEGORIES = ("hoc_tap", "giai_tri", "game", "khac")

# Tập type sự kiện khóa cứng — mục F3 của đề, không thêm bớt.
EVENT_TYPES = (
    "app_start", "app_stop", "domain_query", "blocked_app", "blocked_domain",
    "quota_warning", "locked", "unlock_request", "override_granted",
)
EVENT_FIELDS = {"event_id", "ts", "type", "subject", "duration_sec", "policy_id"}

COMMAND_TYPES = (
    "lock_now", "unlock", "grant_extra", "break_15", "pause_today", "wipe_cache",
)

# Miễn chặn vĩnh viễn (NT6): miền nhà nước (.gov.vn) và giáo dục (.edu.vn —
# cổng thông tin trường học) không bao giờ bị chặn, bất kể luật nào.
NEVER_BLOCK_SUFFIXES = (".gov.vn", ".edu.vn")
_GOV_APEX = {"gov.vn", "edu.vn"}

# Tên miền đích danh miễn chặn vĩnh viễn (NT6): website chính thức của Tổng
# đài quốc gia bảo vệ trẻ em 111 là tongdai111.vn — KHÔNG thuộc .gov.vn,
# nên phải liệt kê riêng. Nguồn xác minh (11/2026): chính trang chủ
# https://tongdai111.vn của Tổng đài 111 (Bộ Y tế); Cổng thông tin điện tử
# tỉnh Nghệ An (thanlinh.nghean.gov.vn) cũng ghi "Website Tổng đài 111:
# Tongdai111.vn".
NEVER_BLOCK_DOMAINS = ("tongdai111.vn", "chinhphu.vn", "baochinhphu.vn")

# Điểm cuối DNS-over-HTTPS (DoH) đã biết: trình duyệt bật DoH là đi vòng qua
# DNS proxy, thoát khỏi toàn bộ lọc web — chặn theo mặc định (F2.3); phụ
# huynh vẫn cho phép đích danh được bằng luật allow. 6 miền đầu khớp các
# dòng ghi chú DoH trong server/data/domain_categories.csv (có test khớp);
# use-application-dns.net là miền canary của Firefox: bị chặn/NXDOMAIN thì
# Firefox tự tắt DoH mặc định.
DOH_ENDPOINTS = (
    "dns.google", "cloudflare-dns.com", "dns.quad9.net", "dns.adguard-dns.com",
    "dns.nextdns.io", "one.one.one.one", "use-application-dns.net",
)

_MULTI_LABEL_SUFFIXES = (
    "edu.vn", "com.vn", "net.vn", "org.vn", "gov.vn", "co.uk", "com.au",
)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,}$")


# ---------------------------------------------------------------- miền
def normalize_domain(domain: object) -> str:
    d = str(domain or "").strip().lower()
    if "://" in d:
        d = d.split("://", 1)[1]
    d = d.split("/")[0].split(":")[0].strip(".")
    return d[4:] if d.startswith("www.") else d


def is_valid_domain(domain: object) -> bool:
    return bool(_DOMAIN_RE.match(normalize_domain(domain)))


def subject_domain(domain: object) -> str:
    """Tên miền cấp hai dùng cho trường subject (không lưu URL đầy đủ)."""
    d = normalize_domain(domain)
    if not d:
        return ""
    labels = d.split(".")
    if len(labels) <= 2:
        return d
    tail2 = ".".join(labels[-2:])
    if tail2 in _MULTI_LABEL_SUFFIXES and len(labels) >= 3:
        return ".".join(labels[-3:])
    return tail2


def domain_matches(host: str, rule_domain: str) -> bool:
    """host thuộc rule_domain hoặc là miền con của nó."""
    h, r = normalize_domain(host), normalize_domain(rule_domain)
    return bool(h and r) and (h == r or h.endswith("." + r))


def is_never_blocked(domain: object, never_block_list=()) -> bool:
    d = normalize_domain(domain)
    if not d:
        return False
    if d in _GOV_APEX or any(d == s.lstrip(".") or d.endswith(s) for s in NEVER_BLOCK_SUFFIXES):
        return True
    if any(domain_matches(d, item) for item in NEVER_BLOCK_DOMAINS):
        return True
    return any(domain_matches(d, item) for item in (never_block_list or ()))


def is_doh_endpoint(domain: object) -> bool:
    """Tên miền (hoặc miền con) là điểm cuối DoH đã biết hay không."""
    d = normalize_domain(domain)
    return bool(d) and any(domain_matches(d, e) for e in DOH_ENDPOINTS)


# ---------------------------------------------------------------- lịch tuần
def default_schedule() -> list[list[int]]:
    """7 ngày (0=Thứ 2) x 48 ô 30 phút; mặc định được dùng 06:00-21:00."""
    rows = []
    for _ in range(7):
        row = [0] * 48
        for slot in range(12, 42):  # 06:00 -> 21:00
            row[slot] = 1
        rows.append(row)
    return rows


def validate_schedule(schedule) -> bool:
    return (
        isinstance(schedule, list) and len(schedule) == 7
        and all(isinstance(r, list) and len(r) == 48 and all(v in (0, 1) for v in r)
                for r in schedule)
    )


def schedule_allows(schedule, when: datetime) -> bool:
    if not validate_schedule(schedule):
        return True  # lịch hỏng -> không khóa oan trẻ
    slot = when.hour * 2 + (1 if when.minute >= 30 else 0)
    return schedule[when.weekday()][slot] == 1


# ---------------------------------------------------------------- policy
def compute_age(dob: date | str | None, today: date | None = None) -> int | None:
    """Tính tuổi theo ngày sinh."""
    if dob is None:
        return None
    if isinstance(dob, str):
        s = dob.strip()
        if not s:
            return None
        try:
            d = date.fromisoformat(s[:10])
        except ValueError:
            return None
    elif isinstance(dob, datetime):
        d = dob.date()
    elif isinstance(dob, date):
        d = dob
    else:
        return None
    ref = today or date.today()
    age = ref.year - d.year - ((ref.month, ref.day) < (d.month, d.day))
    return max(0, age)


def age_group_for(age: int | None) -> str:
    """Nhóm tuổi mặc định: 6-11, 12-15, hoặc 16+."""
    if age is None or age <= 11:
        return "6-11"
    if age <= 15:
        return "12-15"
    return "16+"


def default_policy_document(device_id: int, child_id: int) -> dict:
    return {
        "device_id": int(device_id),
        "child_id": int(child_id),
        "version": 1,
        "issued_at": None,
        "time": {
            "quota_weekday_min": 90,
            "quota_weekend_min": 150,
            "schedule": default_schedule(),
            "warn_at_min": [10, 5, 1],
            "grace_sec": 60,
            "group_budgets_min": {"hoc_tap": None, "giai_tri": 60, "game": 45, "khac": None},
        },
        "apps": [],
        "web": {
            "rules": [],
            "category_policy": dict(DEFAULT_CATEGORY_POLICY),
            "blocked_domains": [],
            "safesearch": True,
            "never_block": [],
        },
        "signature": "",
    }


def default_policy_for_age(device_id: int, child_id: int,
                           dob: date | str | None = None,
                           today: date | None = None) -> dict:
    """Chính sách mặc định khởi tạo theo nhóm tuổi dựa trên ngày sinh của trẻ."""
    doc = default_policy_document(device_id, child_id)
    group = age_group_for(compute_age(dob, today))
    defaults = AGE_GROUP_DEFAULTS[group]
    doc["time"]["quota_weekday_min"] = defaults["quota_weekday_min"]
    doc["time"]["quota_weekend_min"] = defaults["quota_weekend_min"]
    doc["time"]["group_budgets_min"] = dict(defaults["group_budgets_min"])
    doc["web"]["category_policy"] = dict(AGE_GROUP_CATEGORY_POLICY[group])
    return doc


def canonical_policy(doc: dict) -> bytes:
    body = {k: v for k, v in doc.items() if k != "signature"}
    return json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sign_policy(doc: dict, key_hex: str) -> str:
    return hmac.new(bytes.fromhex(key_hex), canonical_policy(doc), hashlib.sha256).hexdigest()


def verify_policy(doc: dict, key_hex: str) -> bool:
    if not isinstance(doc, dict) or not doc.get("signature"):
        return False
    try:
        return hmac.compare_digest(sign_policy(doc, key_hex), str(doc["signature"]))
    except Exception:
        return False


# ---------------------------------------------------------------- sự kiện
def validate_event(ev: object) -> dict:
    """Kiểm tra một sự kiện theo lược đồ F3; trả bản đã chuẩn hóa hoặc raise ValueError."""
    if not isinstance(ev, dict):
        raise ValueError("event must be an object")
    extra = set(ev) - EVENT_FIELDS
    if extra:
        raise ValueError(f"event has fields outside the F3 schema: {sorted(extra)}")
    missing = EVENT_FIELDS - set(ev)
    if missing:
        raise ValueError(f"event missing fields: {sorted(missing)}")
    if ev["type"] not in EVENT_TYPES:
        raise ValueError(f"unknown event type: {ev['type']!r}")
    if not isinstance(ev["event_id"], str) or not ev["event_id"]:
        raise ValueError("event_id must be a non-empty string")
    ts = ev["ts"]
    if not isinstance(ts, (int, float)) or isinstance(ts, bool) or ts <= 0:
        raise ValueError("ts must be a positive epoch number")
    duration = ev["duration_sec"]
    if not isinstance(duration, (int, float)) or isinstance(duration, bool) or duration < 0:
        raise ValueError("duration_sec must be a non-negative number")
    if not isinstance(ev["policy_id"], int) or isinstance(ev["policy_id"], bool):
        raise ValueError("policy_id must be an int (policy version)")
    subject = str(ev["subject"] or "")
    if ev["type"] in ("domain_query", "blocked_domain"):
        subject = subject_domain(subject)  # chỉ tên miền cấp hai, không URL
    return {
        "event_id": ev["event_id"], "ts": float(ts), "type": ev["type"],
        "subject": subject[:255], "duration_sec": float(duration),
        "policy_id": int(ev["policy_id"]),
    }


# Tiến trình hệ thống Windows chạy nền — KHÔNG tính là "ứng dụng con đã dùng"
# trong báo cáo (agent không ghi sự kiện app_start/app_stop cho chúng; báo cáo
# ở agent và server cũng bỏ qua khi tổng hợp). Chỉ ảnh hưởng BÁO CÁO — logic
# chặn ứng dụng dùng danh sách riêng, không đổi.
SYSTEM_PROCESSES = frozenset({
    "system", "registry", "csrss.exe", "winlogon.exe", "wininit.exe",
    "services.exe", "lsass.exe", "explorer.exe", "python.exe", "pythonw.exe",
    "ogk_tray.exe", "ogk-service-host.exe", "svchost.exe", "smss.exe",
    "fontdrvhost.exe", "dwm.exe", "ctfmon.exe", "searchhost.exe",
    "shellexperiencehost.exe", "startmenuexperiencehost.exe",
    "textinputhost.exe", "runtimebroker.exe", "smartscreen.exe",
    "msmpeng.exe", "searchindexer.exe", "conhost.exe", "taskhostw.exe",
    "dllhost.exe", "spoolsv.exe",
    # Dịch vụ nền Windows / driver / antivirus (Dell & Windows 10/11 thực tế)
    "wudfhost.exe", "lsaiso.exe", "ekrn.exe", "egui.exe", "eguiproxy.exe",
    "ecmd.exe", "intelcphdcpsvc.exe", "presentationfontcache.exe",
    "intelcphecisvc.exe", "nvdisplay.container.exe", "nvcontainer.exe",
    "nvtelemetrycontainer.exe", "nvsphelper64.exe", "wavessvc64.exe",
    "wavessyssvc64.exe", "memcompression", "wscript.exe", "cscript.exe",
    "igfxcuiservice.exe", "igfxem.exe", "igfxtray.exe", "igfxpers.exe",
    "igfxhk.exe", "igfxext.exe", "gfxdownloadwrapper.exe", "wmiprvse.exe",
    "rtkaudioservice64.exe", "rtkauduservice64.exe", "ravbg64.exe",
    "rtkngui64.exe", "mpdefendercoreservice.exe", "nissrv.exe",
    "defendersessionhelper.exe", "ensserver.exe", "esif_uf.exe",
    "evteng.exe", "jhi_service.exe", "sqlwriter.exe", "msedgewebview2.exe",
    "useroobebroker.exe", "searchapp.exe", "searchprotocolhost.exe",
    "searchfilterhost.exe", "dptf_helper.exe", "sihost.exe",
    # Tiến trình hệ thống / cập nhật / dọn dẹp / host chạy ngầm Windows 10 Home
    "backgroundtaskhost.exe", "backgroundtransferhost.exe", "dismhost.exe",
    "cleanmgr.exe", "userinit.exe", "updater.exe", "googleupdate.exe",
    "googlecrashhandler.exe", "googlecrashhandler64.exe",
    "microsoftedgeupdate.exe", "onedrivestandaloneupdater.exe",
    "software_reporter_tool.exe", "crashpad_handler.exe",
    "elevation_service.exe", "tiworker.exe", "trustedinstaller.exe",
    "mousocoreworker.exe", "musnotifyicon.exe", "musnotification.exe",
    "musnotificationux.exe", "usoclient.exe", "wuauclt.exe",
    "compattelrunner.exe", "devicecensus.exe", "waasmedicagent.exe",
    "sedlauncher.exe", "sihclient.exe", "wermgr.exe", "werfault.exe",
    "consent.exe", "audiodg.exe", "applicationframehost.exe", "lockapp.exe",
    "logonui.exe", "dashost.exe", "unsecapp.exe", "comppkgsrv.exe",
    "systemsettingsbroker.exe", "settingssynchost.exe",
    "cloudexperiencehost.exe", "chxsmartscreen.exe", "pickerhost.exe",
    "browser_broker.exe", "phoneexperiencehost.exe", "widgets.exe",
    "widgetservice.exe", "securityhealthservice.exe",
    "securityhealthsystray.exe", "securityhealthhost.exe", "sppsvc.exe",
    "msiexec.exe", "rundll32.exe", "regsvr32.exe", "ngen.exe", "ngentask.exe",
    "mscorsvw.exe", "vssvc.exe", "quickset.exe",
    "samsungportablessdmon_1.0.exe",
})

_SYSTEM_PROC_PREFIXES = (
    "igfx", "intelcp", "gfxdownload", "googleupdate", "microsoftedgeupdate",
    "backgroundtask", "backgroundtransfer", "dismhost", "nvdisplay",
    "nvtelemetry", "rtkaudio", "ravbg", "rtkngui", "esif_", "mousocore",
    "musnotif", "securityhealth", "defendersession", "wuauclt", "usoclient",
    "tiworker", "compattel", "devicecensus", "waasmedic", "supportassist",
    "ddvdatacollector", "ddvrules", "ddvcollector", "waves", "egui", "ekrn",
    "ogk-service-host", "samsungportablessdmon",
)

_SYSTEM_PROC_SUFFIXES = (
    "taskhost.exe", "dismhost.exe", "broker.exe", "updater.exe", "update.exe",
    "crashhandler.exe", "crashhandler64.exe", "telemetry.exe",
    "notifyicon.exe", "notificationux.exe", "datacollector.exe",
    "coreworker.exe", "sessionhelper.exe", "downloadwrapper.exe",
    "pkgsrv.exe", "syssvc64.exe", "audioservice64.exe", "webview2.exe",
)

_SYSTEM_EXE_DIRS = (
    "\\windows\\systemapps\\",
    "\\windows\\winsxs\\",
    "\\windows\\servicing\\",
    "\\windows\\immersivecontrolpanel\\",
    "\\windows\\systemresources\\",
    "\\windows\\system32\\driverstore\\",
    "\\programdata\\microsoft\\windows defender\\",
    "\\google\\update\\",
    "\\microsoft\\edgeupdate\\",
    "\\microsoft\\edgewebview\\",
)


def is_system_process(name: object, exe: object = "") -> bool:
    """Tiến trình hệ thống / cập nhật / tiện ích nền không nên đưa vào báo cáo
    "ứng dụng con đã dùng". Không ảnh hưởng tới luật chặn app tường minh."""
    lname = str(name or "").strip().lower()
    if not lname:
        return True
    if lname in SYSTEM_PROCESSES:
        return True
    if any(lname.startswith(p) for p in _SYSTEM_PROC_PREFIXES):
        return True
    if any(lname.endswith(s) for s in _SYSTEM_PROC_SUFFIXES):
        return True
    lexe = str(exe or "").strip().lower().replace("/", "\\")
    if lexe and any(d in lexe for d in _SYSTEM_EXE_DIRS):
        return True
    return False


# Tên miền hạ tầng / cập nhật hệ điều hành / telemetry / CDN chạy ngầm —
# trẻ KHÔNG chủ động mở các trang này nên loại khỏi thống kê domain_query
# (KHÔNG ảnh hưởng tới luật chặn web hay SafeSearch).
BACKGROUND_DOMAINS = frozenset({
    # Windows / Microsoft OS nền, cập nhật, kiểm tra kết nối, Edge/Widgets
    "microsoft.com", "windows.com", "windowsupdate.com", "msftncsi.com",
    "msftconnecttest.com", "msedge.net", "msn.com", "live.com",
    "microsoftonline.com", "windows.net", "azureedge.net",
    "trafficmanager.net", "msecnd.net", "sfx.ms", "s-microsoft.com",
    "virtualearth.net", "bingapis.com", "skypeassets.com", "msocsp.com",
    "office.net", "office365.com", "bing.net",
    # Google / Chrome / CDN / chứng chỉ số / đo lường nền (giữ google.com, youtube.com)
    "googleapis.com", "gstatic.com", "gvt1.com", "gvt2.com", "ggpht.com",
    "googleusercontent.com", "googlesyndication.com", "googletagmanager.com",
    "google-analytics.com", "doubleclick.net", "googleadservices.com",
    "pki.goog", "1e100.net", "ytimg.com", "googlevideo.com",
    "lencr.org", "digicert.com", "sectigo.com", "globalsign.com",
    "comodoca.com", "verisign.com", "entrust.net", "amazontrust.com",
    "usertrust.com", "akamai.net", "akamaiedge.net", "akamaized.net",
    "akamaihd.net", "edgekey.net", "edgesuite.net", "cloudfront.net",
    "fastly.net", "fastlylb.net", "fbcdn.net", "fbsbx.com",
    "cdninstagram.com", "twimg.com", "tiktokcdn.com", "ttwstatic.com",
    "scorecardresearch.com", "demdex.net", "doubleverify.com", "adnxs.com",
    "criteo.com", "taboola.com", "outbrain.com", "sentry.io",
    "datadoghq.com", "newrelic.com", "crashlytics.com", "app-measurement.com",
    # Driver phần cứng & antivirus gọi nền
    "intel.com", "eset.com", "nvidia.com", "amd.com", "realtek.com",
    "dell.com", "hp.com", "lenovo.com", "asus.com", "acer.com",
    "logitech.com",
})

_BACKGROUND_HOST_PREFIXES = (
    "update.", "updates.", "updater.", "ocsp.", "crl.", "ctldl.",
    "telemetry.", "events.data.", "v10.events.", "v20.events.",
    "settings-win.", "safebrowsing.", "clients1.", "clients2.", "clients3.",
    "clients4.", "clients5.", "clients6.", "clientservices.",
    "optimizationguide-pa.", "content-autofill.", "connectivitycheck.",
    "msftconnecttest.", "msftncsi.", "dns.msftncsi.", "time.windows.",
    "time.nist.", "ntp.", "wpad.", "isatap.", "autodiscover.",
    "detectportal.", "firefox.settings.", "push.services.", "arc.msn.",
    "edge.microsoft.", "smartscreen.", "wdcp.", "fe2.", "fe3.",
    "sls.update.", "au.download.", "download.windowsupdate.",
    "dl.google.", "edgedl.", "accounts.google.", "client.",
)

_LOCAL_DOMAIN_SUFFIXES = (
    ".in-addr.arpa", ".ip6.arpa", ".local", ".lan", ".home",
    ".internal", ".localdomain",
)


def is_background_domain(domain: object) -> bool:
    """Tên miền chạy ngầm của hệ điều hành / cập nhật / telemetry / CDN.
    Dùng để lọc nhiễu ở thống kê domain_query (cả lúc ghi lẫn lúc đọc báo cáo);
    KHÔNG ảnh hưởng tới quyết định chặn web hay SafeSearch."""
    raw = normalize_domain(domain)
    if not raw:
        return True
    if raw in ("in-addr.arpa", "ip6.arpa", "localhost") or any(
            raw.endswith(s) for s in _LOCAL_DOMAIN_SUFFIXES):
        return True
    if any(raw.startswith(p) for p in _BACKGROUND_HOST_PREFIXES):
        return True
    subj = subject_domain(raw)
    return subj in BACKGROUND_DOMAINS
