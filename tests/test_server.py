# OpenGuard Kids v2 — bộ test server (vòng 1: unit + contract + API).
# Chạy: .venv/bin/python -m pytest tests/ -v
import time
import uuid

import pyotp
from fastapi.testclient import TestClient

from app.main import app, purge_old_data
from app.models import PairingCode, SessionLocal
from shared.contract import verify_policy

PW = "Test12345!"


class ParentSession:
    """Một phụ huynh với TestClient riêng (cookie tách biệt) + CSRF tự động."""

    def __init__(self, email=None, password=PW, totp=False):
        self.client = TestClient(app)
        self.email = email or f"parent-{uuid.uuid4().hex[:10]}@example.com"
        self.password = password
        r = self.client.post("/auth/register",
                             json={"email": self.email, "password": password,
                                   "enable_totp": totp})
        assert r.status_code == 201, r.text
        self.totp_uri = r.json().get("totp_uri")
        self.csrf = None

    def login(self, password=None, totp_code=None):
        body = {"email": self.email, "password": password or self.password}
        if totp_code:
            body["totp"] = totp_code
        r = self.client.post("/auth/login", json=body)
        if r.status_code == 200:
            self.csrf = r.json()["csrf_token"]
        return r

    def login_ok(self):
        r = self.login()
        assert r.status_code == 200, r.text
        return r

    def _h(self, csrf=True):
        return {"X-CSRF-Token": self.csrf} if csrf and self.csrf else {}

    def post(self, url, json=None, csrf=True):
        return self.client.post(url, json=json or {}, headers=self._h(csrf))

    def put(self, url, json=None, csrf=True):
        return self.client.put(url, json=json or {}, headers=self._h(csrf))

    def delete(self, url, csrf=True):
        return self.client.delete(url, headers=self._h(csrf))

    def get(self, url):
        return self.client.get(url)

    def add_child(self, name="Be An"):
        r = self.post("/children", {"name": name, "dob": "2017-05-01"})
        assert r.status_code == 201, r.text
        return r.json()

    def pair_device(self, child_id, name="May cua be"):
        r = self.post("/pairing-codes", {"child_id": child_id})
        assert r.status_code == 201, r.text
        code = r.json()["code"]
        assert len(code) == 8
        c = TestClient(app)
        r = c.post("/pairing/redeem", json={"code": code, "device_name": name,
                                            "fingerprint": "fp-test-123"})
        assert r.status_code == 201, r.text
        return r.json()


def dev_headers(dev, token_key="access_token"):
    return {"Authorization": f"Bearer {dev[token_key]}"}


def enrolled_parent():
    p = ParentSession()
    p.login_ok()
    child = p.add_child()
    dev = p.pair_device(child["id"])
    return p, child, dev


def push_events(dev, events):
    c = TestClient(app)
    return c.post("/device/events", json={"events": events}, headers=dev_headers(dev))


def ev(type_, subject="", duration=0, ts=None, policy_id=1):
    return {"event_id": uuid.uuid4().hex, "ts": ts or time.time(), "type": type_,
            "subject": subject, "duration_sec": duration, "policy_id": policy_id}


# ----------------------------------------------------------------------
def test_password_min_length_and_csrf():
    c = TestClient(app)
    r = c.post("/auth/register", json={"email": f"x-{uuid.uuid4().hex[:6]}@e.com",
                                       "password": "Short123!"})  # 9 ký tự
    assert r.status_code == 422, r.text
    p = ParentSession()
    p.login_ok()
    r = p.post("/children", {"name": "Be"}, csrf=False)
    assert r.status_code == 403, r.text  # thiếu CSRF -> chặn
    r = p.post("/children", {"name": "Be"})
    assert r.status_code == 201, r.text


def test_logout_revokes_session():
    p = ParentSession()
    p.login_ok()
    assert p.get("/auth/me").status_code == 200
    r = p.post("/auth/logout")
    assert r.status_code == 200, r.text
    assert p.get("/auth/me").status_code == 401  # phiên đã hủy phía server


def test_login_lockout_after_5_failures():
    p = ParentSession()
    for _ in range(5):
        r = p.login(password="WrongPass123")
        assert r.status_code == 401, r.text
    r = p.login()  # đúng mật khẩu nhưng tài khoản đang khóa tạm
    assert r.status_code == 423, r.text


def test_totp_flow():
    p = ParentSession(totp=True)
    assert p.totp_uri and "secret=" in p.totp_uri
    secret = p.totp_uri.split("secret=")[1].split("&")[0]
    r = p.login()
    assert r.status_code == 401  # thiếu TOTP
    r = p.login(totp_code=pyotp.TOTP(secret).now())
    assert r.status_code == 200, r.text


def test_pairing_flow_and_signed_policy():
    p, child, dev = enrolled_parent()
    assert dev["child_id"] == child["id"] and len(dev["policy_key"]) == 64
    c = TestClient(app)
    r = c.post("/device/heartbeat", json={"policy_version": 0}, headers=dev_headers(dev))
    assert r.status_code == 200 and r.json()["latest_policy_version"] == 1, r.text
    r = c.post("/device/heartbeat", json={})
    assert r.status_code == 401
    r = c.get("/device/policy", headers=dev_headers(dev))
    doc = r.json()
    assert verify_policy(doc, dev["policy_key"]), "policy phải ký đúng HMAC"
    assert doc["time"]["quota_weekday_min"] == 90
    blocked = set(doc["web"]["blocked_domains"])
    assert "facebook.com" in blocked          # mang_xa_hoi: block theo mặc định 6-11
    assert "youtube.com" in blocked           # bản chính YouTube xếp mang_xa_hoi (không dành cho <13)
    assert "youtubekids.com" not in blocked   # YouTube Kids mới thuộc giai_tri: allow
    assert not any(d.endswith(".gov.vn") for d in blocked)  # NT6
    assert "hcmus.edu.vn" not in blocked
    # mã ghép đôi dùng lại -> 404
    codes = [pc for pc in _pairing_rows(p)]
    r = c.post("/pairing/redeem", json={"code": codes[0], "device_name": "x",
                                        "fingerprint": "y"})
    assert r.status_code == 404, r.text


def _pairing_rows(_parent):
    db = SessionLocal()
    try:
        return [r.code_hash for r in db.query(PairingCode).all()]
    finally:
        db.close()


def test_policy_update_bumps_version_audit_and_idor():
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    r = p.put(f"/policy/{did}/time", {"quota_weekday_min": 3})
    assert r.status_code == 200, r.text
    doc = r.json()
    assert doc["version"] == 2 and doc["time"]["quota_weekday_min"] == 3
    assert verify_policy(doc, dev["policy_key"])
    r = p.get("/audit")
    rows = [a for a in r.json() if a["action"] == "policy.update"]
    assert rows and rows[0]["old"]["time"]["quota_weekday_min"] == 90
    assert rows[0]["new"]["time"]["quota_weekday_min"] == 3
    assert rows[0]["ip"]
    # IDOR: phụ huynh khác không xem/sửa được, audit không lộ chéo
    q = ParentSession()
    q.login_ok()
    assert q.get(f"/policy/{did}").status_code == 404
    assert q.put(f"/policy/{did}/time", {"quota_weekday_min": 1}).status_code == 404
    assert all(a["action"] != "policy.update" for a in q.get("/audit").json())


def test_never_block_cannot_be_blocked():
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    r = p.post(f"/policy/{did}/web", {"domain": "moet.gov.vn", "action": "block"})
    assert r.status_code == 400, r.text  # .gov.vn miễn chặn vĩnh viễn
    r = p.post(f"/policy/{did}/web", {"domain": "abc.edu.vn", "action": "block"})
    assert r.status_code == 400, r.text  # .edu.vn (cổng trường học) miễn chặn cứng
    r = p.post(f"/policy/{did}/web", {"domain": "tongdai111.vn", "action": "block"})
    assert r.status_code == 400, r.text  # Tổng đài 111: miền .vn, miễn chặn đích danh
    r = p.put(f"/policy/{did}/web-settings", {"never_block": ["truongbe.edu.vn"]})
    assert r.status_code == 200, r.text
    r = p.post(f"/policy/{did}/web", {"domain": "portal.truongbe.edu.vn", "action": "block"})
    assert r.status_code == 400, r.text  # cổng trường đã khai báo -> miễn chặn


def test_access_token_expiry_enforced():
    from datetime import datetime, timedelta

    from app.models import Device, SessionLocal
    p, child, dev = enrolled_parent()
    c = TestClient(app)
    h = dev_headers(dev)
    assert c.get("/child/summary", headers=h).status_code == 200  # còn hạn -> 200
    db = SessionLocal()
    row = db.query(Device).filter_by(id=dev["device_id"]).first()
    delta = (row.access_expires_at - datetime.utcnow()).total_seconds()
    assert 895 <= delta <= 905, delta  # hạn = now + 15 phút, sai số <= 5s
    row.access_expires_at = datetime.utcnow() - timedelta(seconds=1)
    db.commit()
    db.close()
    assert c.get("/child/summary", headers=h).status_code == 401  # hết hạn -> 401


def test_child_audit_has_old_and_masked_ip():
    from app.main import _mask_ip
    assert _mask_ip("113.161.20.5") == "113.161.x.x"
    assert _mask_ip("2001:db8:aaaa:bbbb::1").startswith("2001:db8:")
    assert _mask_ip(None) is None
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    r = p.put(f"/policy/{did}/time", {"quota_weekday_min": 111})
    assert r.status_code == 200, r.text
    c = TestClient(app)
    rows = c.get("/child/audit", headers=dev_headers(dev)).json()
    upd = [a for a in rows if a["action"] == "policy.update"]
    assert upd, rows
    assert "old" in upd[0] and upd[0]["new"] is not None and "ip" in upd[0]


def test_refresh_rotation_and_revoke():
    p, child, dev = enrolled_parent()
    c = TestClient(app)
    r = c.post("/device/refresh", json={"refresh_token": dev["refresh_token"]})
    assert r.status_code == 200, r.text
    new_access = r.json()["access_token"]
    r = c.post("/device/heartbeat", json={}, headers={"Authorization": f"Bearer {new_access}"})
    assert r.status_code == 200
    r = c.post("/device/heartbeat", json={}, headers=dev_headers(dev))  # access cũ đã bị thay
    assert r.status_code == 401
    dev2 = {**dev, "access_token": new_access}
    r = p.post(f"/devices/{dev['device_id']}/revoke")
    assert r.status_code == 200, r.text
    r = c.post("/device/heartbeat", json={}, headers=dev_headers(dev2))
    assert r.status_code == 401
    r = c.post("/device/refresh", json={"refresh_token": dev["refresh_token"]})
    assert r.status_code == 401


def test_events_schema_dedupe_and_subject_normalization():
    p, child, dev = enrolled_parent()
    events = [ev("app_stop", "game.exe", 1800), ev("domain_query", "www.youtube.com")]
    r = push_events(dev, events)
    assert r.status_code == 201 and r.json() == {"accepted": 2, "duplicates": 0}, r.text
    r = push_events(dev, events)  # gửi lại nguyên lô (mất phản hồi) -> không đếm trùng
    assert r.json() == {"accepted": 0, "duplicates": 2}, r.text
    bad = ev("app_stop", "x.exe", 1)
    bad["url"] = "http://example.com/full"  # trường ngoài lược đồ F3
    r = push_events(dev, [bad])
    assert r.status_code == 422, r.text
    bad2 = ev("keylog", "x", 0)
    r = push_events(dev, [bad2])
    assert r.status_code == 422, r.text
    rep = p.get(f"/reports/{dev['device_id']}").json()
    assert rep["top_domains"][0] == {"domain": "youtube.com", "queries": 1}


def test_reports_daily_and_week():
    p, child, dev = enrolled_parent()
    now = time.time()
    events = [ev("app_stop", "game.exe", 1800, now), ev("app_stop", "word.exe", 600, now),
              ev("domain_query", "youtube.com", 0, now), ev("domain_query", "youtube.com", 0, now),
              ev("domain_query", "facebook.com", 0, now),
              ev("blocked_app", "game.exe", 0, now), ev("blocked_app", "game.exe", 0, now),
              ev("blocked_domain", "facebook.com", 0, now)]
    assert push_events(dev, events).status_code == 201
    rep = p.get(f"/reports/{dev['device_id']}").json()
    assert rep["total_app_minutes"] == 40, rep
    assert rep["top_apps"][0] == {"app": "game.exe", "minutes": 30.0}
    assert rep["top_domains"][0] == {"domain": "youtube.com", "queries": 2}
    assert rep["blocks"] == {"blocked_app": 2, "blocked_domain": 1}
    week = p.get(f"/reports/{dev['device_id']}/week").json()
    assert len(week["days"]) == 7 and week["days"][-1]["total_app_minutes"] == 40


def test_child_week_matches_parent_week(tmp_path):
    """NT5: báo cáo phía TRẺ (agent tự tính từ kho sự kiện cục bộ bằng
    _week_summary) phải khớp báo cáo phía PHỤ HUYNH (server) trên cùng một
    dữ liệu — số lần chặn trong ngày, top ứng dụng và tổng phút ứng dụng.
    (Phần "đã dùng/hạn mức" phía trẻ lấy từ bộ đếm quota của chính máy —
    cũng là số server nhận qua heartbeat.)"""
    p, child, dev = enrolled_parent()
    now = time.time()
    raw = [("app_stop", "game.exe", 1800), ("app_stop", "word.exe", 600),
           ("blocked_app", "game.exe", 0), ("blocked_app", "game.exe", 0),
           ("blocked_domain", "facebook.com", 0)]
    assert push_events(dev, [ev(t, s, d, now) for t, s, d in raw]).status_code == 201
    rep = p.get(f"/reports/{dev['device_id']}").json()
    week = p.get(f"/reports/{dev['device_id']}/week").json()

    from agent.local_store import LocalStore
    from agent.policy import PolicyManager
    from agent.timekeeper import TimeKeeper
    import agent.service as svc
    from shared.contract import default_policy_document
    store = LocalStore(str(tmp_path / "agent.db"))
    for t, s, d in raw:
        store.queue_event(t, s, d, ts=now)
    pm = PolicyManager(store, "")
    pm._doc = default_policy_document(1, 1)
    mine = svc._week_summary(store, TimeKeeper(store, pm))
    my_today = mine["days"][-1]
    assert my_today["blocks"] == rep["blocks"] == {"blocked_app": 2, "blocked_domain": 1}
    assert mine["top_apps"][0] == rep["top_apps"][0] == {"app": "game.exe", "minutes": 30.0}
    assert sum(a["minutes"] for a in mine["top_apps"]) == 40
    assert sum(d["total_app_minutes"] for d in week["days"]) == 40


def test_commands_via_heartbeat_and_ack():
    p, child, dev = enrolled_parent()
    r = p.post("/commands", {"device_id": dev["device_id"], "type": "lock_now"})
    assert r.status_code == 201 and r.json()["status"] == "pending", r.text
    cmd_id = r.json()["id"]
    c = TestClient(app)
    r = c.post("/device/heartbeat", json={}, headers=dev_headers(dev))
    pending = r.json()["pending_commands"]
    assert [x["id"] for x in pending] == [cmd_id]
    r = c.post("/device/heartbeat", json={}, headers=dev_headers(dev))
    assert r.json()["pending_commands"] == []  # đã sent, không phát lại
    r = c.post(f"/device/commands/{cmd_id}/ack", headers=dev_headers(dev))
    assert r.json()["status"] == "done"


def test_child_requests_extra_time_and_false_block():
    p, child, dev = enrolled_parent()
    c = TestClient(app)
    r = c.post("/device/requests", json={"type": "extra_time", "minutes": 15,
                                         "reason": "con sap xong bai"}, headers=dev_headers(dev))
    assert r.status_code == 201, r.text
    req_id = r.json()["id"]
    rows = p.get("/requests?status=pending").json()
    assert any(x["id"] == req_id for x in rows)
    r = p.post(f"/requests/{req_id}/decide", {"decision": "approved"})
    assert r.status_code == 200 and r.json()["status"] == "approved", r.text
    assert r.json()["followup_commands"] and \
        r.json()["followup_commands"][0]["type"] == "grant_extra"
    rows = c.get("/device/requests", headers=dev_headers(dev)).json()
    assert rows[0]["status"] == "approved"  # trẻ nhận được phản hồi (NT3)
    # báo chặn nhầm -> duyệt -> server tự thêm luật allow
    r = c.post("/device/requests", json={"type": "false_block", "subject": "hocmai.vn",
                                         "reason": "trang hoc bai"}, headers=dev_headers(dev))
    req2 = r.json()["id"]
    r = p.post(f"/requests/{req2}/decide", {"decision": "approved"})
    assert r.status_code == 200, r.text
    doc = p.get(f"/policy/{dev['device_id']}").json()
    assert any(x["domain"] == "hocmai.vn" and x["action"] == "allow"
               for x in doc["web"]["rules"])
    assert "hocmai.vn" not in doc["web"]["blocked_domains"]


def test_delete_child_data_wipes_server_and_notifies_agent():
    p, child, dev = enrolled_parent()
    assert push_events(dev, [ev("app_stop", "game.exe", 300)]).status_code == 201
    r = p.delete(f"/children/{child['id']}/data")
    assert r.status_code == 200 and r.json()["events_deleted"] == 1, r.text
    rep = p.get(f"/reports/{dev['device_id']}").json()
    assert rep["event_count"] == 0
    c = TestClient(app)
    hb = c.post("/device/heartbeat", json={}, headers=dev_headers(dev)).json()
    assert any(x["type"] == "wipe_cache" for x in hb["pending_commands"])


def test_child_view_summary_and_audit():
    p, child, dev = enrolled_parent()
    p.put(f"/policy/{dev['device_id']}/time", {"quota_weekday_min": 45})
    assert push_events(dev, [ev("app_stop", "word.exe", 900)]).status_code == 201
    c = TestClient(app)
    s = c.get("/child/summary", headers=dev_headers(dev)).json()
    assert s["total_app_minutes"] == 15, s
    a = c.get("/child/audit", headers=dev_headers(dev)).json()
    assert any(x["action"] == "policy.update" for x in a), a


def test_retention_purge_90_days():
    p, child, dev = enrolled_parent()
    old_ts = time.time() - 100 * 86400
    assert push_events(dev, [ev("app_stop", "old.exe", 60, old_ts),
                             ev("app_stop", "new.exe", 60)]).status_code == 201
    db = SessionLocal()
    try:
        out = purge_old_data(db)
    finally:
        db.close()
    assert out["events_deleted"] >= 1
    rep = p.get(f"/reports/{dev['device_id']}").json()
    assert rep["total_app_minutes"] == 1  # chỉ còn sự kiện hôm nay


def test_domain_catalog_seeded():
    p = ParentSession()
    p.login_ok()
    rows = p.get("/domains").json()
    assert len(rows) >= 200, len(rows)
    edu = p.get("/domains?category=giao_duc").json()
    assert len(edu) >= 60


def test_admin_overview_forbidden_for_plain_parent():
    p = ParentSession()
    p.login_ok()
    assert p.get("/admin/overview").status_code == 403


def test_false_block_approval_for_windows_exe_updates_app_rules():
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    # Phụ huynh chặn notepad.exe
    r = p.post(f"/policy/{did}/apps", {"name": "notepad.exe", "action": "block", "category": "khac"})
    assert r.status_code == 201, r.text
    # Trẻ báo chặn nhầm notepad.exe
    c = TestClient(app)
    r = c.post("/device/requests", json={"type": "false_block", "subject": "notepad.exe",
                                         "reason": "ghi chu bai hoc"}, headers=dev_headers(dev))
    assert r.status_code == 201, r.text
    req_id = r.json()["id"]
    # Phụ huynh duyệt -> phải gỡ luật block notepad.exe trong apps và KHÔNG thêm vào web.rules
    r = p.post(f"/requests/{req_id}/decide", {"decision": "approved", "note": "bo mo lai roi"})
    assert r.status_code == 200, r.text
    doc = p.get(f"/policy/{did}").json()
    assert not any(w["domain"] == "notepad.exe" for w in doc["web"]["rules"])
    app_rules = [a for a in doc["apps"] if a["name"] == "notepad.exe"]
    assert app_rules and all(a["action"] == "allow" for a in app_rules), app_rules


def test_child_view_role_blocked_from_parent_writes():
    from app.models import Parent
    p = ParentSession()
    p.login_ok()
    db = SessionLocal()
    try:
        row = db.query(Parent).filter_by(email=p.email).first()
        row.role = "child-view"
        db.commit()
    finally:
        db.close()
    assert p.get("/auth/me").status_code == 200
    assert p.post("/children", {"name": "Blocked"}).status_code == 403
    assert p.get("/children").status_code == 403


def test_heartbeat_telemetry_hourly_report_and_child_week():
    p, child, dev = enrolled_parent()
    c = TestClient(app)
    r = c.post("/device/heartbeat", json={"used_today_sec": 1200, "policy_version": 1,
                                          "status": "active"}, headers=dev_headers(dev))
    assert r.status_code == 200, r.text
    kids = p.get("/children").json()
    dinfo = [d for k in kids for d in k["devices"] if d["id"] == dev["device_id"]][0]
    assert dinfo["online"] is True
    assert dinfo["last_used_today_sec"] == 1200
    assert dinfo["last_policy_version"] == 1
    assert dinfo["last_status"] == "active"
    assert dinfo["last_seen"].endswith("Z")
    assert push_events(dev, [ev("app_stop", "word.exe", 600)]).status_code == 201
    rep = p.get(f"/reports/{dev['device_id']}").json()
    assert isinstance(rep["hourly_minutes"], list) and len(rep["hourly_minutes"]) == 24
    assert sum(rep["hourly_minutes"]) == 10.0
    wk = c.get("/child/week", headers=dev_headers(dev)).json()
    assert len(wk["days"]) == 7 and wk["days"][-1]["total_app_minutes"] == 10.0
    assert p.get(f"/reports/{dev['device_id']}?date=not-a-date").status_code == 422


def test_change_password_and_totp_lifecycle():
    p = ParentSession()
    p.login_ok()
    new_pw = "NewSecurePass99!"
    r = p.post("/auth/change-password", {"old_password": PW, "new_password": new_pw})
    assert r.status_code == 200, r.text
    assert p.login(password=PW).status_code == 401
    assert p.login(password=new_pw).status_code == 200
    # Setup + Enable TOTP
    r = p.post("/auth/totp/setup", {"password": new_pw})
    assert r.status_code == 200 and r.json()["secret"], r.text
    secret = r.json()["secret"]
    code = pyotp.TOTP(secret).now()
    r = p.post("/auth/totp/enable", {"password": new_pw, "secret": secret, "code": code})
    assert r.status_code == 200 and r.json()["totp_enabled"] is True
    assert p.get("/auth/me").json()["totp_enabled"] is True
    assert p.login(password=new_pw).status_code == 401  # thiếu TOTP
    assert p.login(password=new_pw, totp_code=pyotp.TOTP(secret).now()).status_code == 200
    # Disable TOTP
    r = p.post("/auth/totp/disable", {"password": new_pw, "totp": pyotp.TOTP(secret).now()})
    assert r.status_code == 200 and r.json()["totp_enabled"] is False


def test_rule_and_request_input_validation():
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    assert p.post(f"/policy/{did}/web", {"domain": "example.com", "action": "bad"}).status_code == 422
    assert p.post(f"/policy/{did}/web", {"domain": "not a domain", "action": "block"}).status_code == 422
    assert p.post(f"/policy/{did}/apps", {"name": "a.exe", "sha256": "short", "action": "block"}).status_code == 422
    assert p.put(f"/policy/{did}/time", {"quota_weekday_min": -5}).status_code == 422
    c = TestClient(app)
    assert c.post("/device/requests", json={"type": "extra_time", "minutes": -10},
                  headers=dev_headers(dev)).status_code == 422


def test_server_report_filters_background_apps_and_domains():
    p, child, dev = enrolled_parent()
    now = time.time()
    events = [
        ev("app_stop", "chrome.exe", 240, now),
        ev("app_stop", "backgroundTaskHost.exe", 180, now),
        ev("app_stop", "GfxDownloadWrapper.exe", 60, now),
        ev("app_stop", "DismHost.exe", 60, now),
        ev("app_stop", "updater.exe", 30, now),
        ev("app_stop", "egui.exe", 30, now),
        ev("domain_query", "microsoft.com", 0, now),
        ev("domain_query", "googleapis.com", 0, now),
        ev("domain_query", "windowsupdate.com", 0, now),
        ev("domain_query", "intel.com", 0, now),
        ev("domain_query", "lienlacdientu.vn", 0, now),
    ]
    assert push_events(dev, events).status_code == 201
    rep = p.get(f"/reports/{dev['device_id']}").json()
    assert [a["app"] for a in rep["top_apps"]] == ["chrome.exe"]
    assert [d["domain"] for d in rep["top_domains"]] == ["lienlacdientu.vn"]


def test_login_rate_limit():
    from app.main import _rate_buckets
    c = TestClient(app)
    codes = set()
    try:
        for i in range(65):
            r = c.post("/auth/login", json={"email": f"nobody-{i}@example.com",
                                            "password": "Whatever123"})
            codes.add(r.status_code)
        assert 429 in codes, codes
    finally:
        _rate_buckets.clear()


def test_child_age_calculation_and_age_based_default_policy():
    from datetime import date, timedelta
    from shared.contract import compute_age

    assert compute_age(date(2017, 5, 1), today=date(2026, 12, 17)) == 9
    assert compute_age(date(2014, 12, 20), today=date(2026, 12, 17)) == 11
    p = ParentSession()
    p.login_ok()
    future_dob = (date.today() + timedelta(days=30)).isoformat()
    assert p.post("/children", {"name": "Future", "dob": future_dob}).status_code == 422

    yr = date.today().year
    c6 = p.post("/children", {"name": "Be 9", "dob": f"{yr - 9}-01-01"}).json()
    c13 = p.post("/children", {"name": "Be 13", "dob": f"{yr - 13}-01-01"}).json()
    c17 = p.post("/children", {"name": "Be 17", "dob": f"{yr - 17}-01-01"}).json()
    assert c6["age"] == 9 and c6["age_group"] == "6-11"
    assert c13["age"] == 13 and c13["age_group"] == "12-15"
    assert c17["age"] == 17 and c17["age_group"] == "16+"

    d6 = p.pair_device(c6["id"], "May 6-11")
    d13 = p.pair_device(c13["id"], "May 12-15")
    d17 = p.pair_device(c17["id"], "May 16+")
    pol6 = p.get(f"/policy/{d6['device_id']}").json()
    pol13 = p.get(f"/policy/{d13['device_id']}").json()
    pol17 = p.get(f"/policy/{d17['device_id']}").json()
    assert pol6["time"]["quota_weekday_min"] == 90
    assert pol6["web"]["category_policy"]["tro_choi"] == "block"
    assert pol13["time"]["quota_weekday_min"] == 120
    assert pol13["web"]["category_policy"]["tro_choi"] == "allow"
    assert pol13["web"]["category_policy"]["mang_xa_hoi"] == "block"
    assert pol17["time"]["quota_weekday_min"] == 150
    assert pol17["web"]["category_policy"]["mang_xa_hoi"] == "allow"
    assert pol17["web"]["category_policy"]["khong_phu_hop"] == "block"

    upd = p.put(f"/children/{c6['id']}", {"name": "Be 10", "dob": f"{yr - 10}-01-01"})
    assert upd.status_code == 200 and upd.json()["age"] == 10 and upd.json()["name"] == "Be 10"


def test_daily_usage_screen_time_and_hourly_split_cap():
    from datetime import datetime, time as dtime
    from app.models import DailyUsage

    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    c = TestClient(app)
    today = datetime.now().date()
    r = c.post("/device/heartbeat", json={"used_today_sec": 2280, "date": today.isoformat()},
               headers=dev_headers(dev))
    assert r.status_code == 200
    ts_1930 = datetime.combine(today, dtime(19, 30)).timestamp()
    events = [ev("app_stop", "chrome.exe", 5400, ts_1930),
              ev("app_stop", "notepad.exe", 5400, ts_1930)]
    assert push_events(dev, events).status_code == 201
    rep = p.get(f"/reports/{did}").json()
    assert rep["screen_time_minutes"] == 38.0
    assert all(m <= 60.0 for m in rep["hourly_minutes"]), rep["hourly_minutes"]
    assert rep["hourly_minutes"][18] == 60.0
    assert rep["hourly_minutes"][19] == 60.0
    wk = p.get(f"/reports/{did}/week").json()
    assert wk["days"][-1]["screen_time_minutes"] == 38.0

    # Delete child data wipes DailyUsage too
    assert p.delete(f"/children/{child['id']}/data").status_code == 200
    assert p.get(f"/reports/{did}").json()["screen_time_minutes"] is None

    # 90-day retention purges old DailyUsage
    db = SessionLocal()
    try:
        db.add(DailyUsage(device_id=did, day="2020-01-01", used_sec=600))
        db.commit()
        out = purge_old_data(db)
        assert out["daily_usage_deleted"] >= 1
    finally:
        db.close()


def test_device_events_report_endpoint_and_idor():
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    now = time.time()
    events = [
        ev("app_stop", "chrome.exe", 120, now),
        ev("app_stop", "backgroundTaskHost.exe", 120, now),
        ev("domain_query", "hocmai.vn", 0, now),
        ev("domain_query", "googleapis.com", 0, now),
        ev("blocked_domain", "facebook.com", 0, now),
    ]
    assert push_events(dev, events).status_code == 201
    rows = p.get(f"/reports/{did}/events").json()
    subjects = [r["subject"] for r in rows]
    assert "chrome.exe" in subjects and "hocmai.vn" in subjects and "facebook.com" in subjects
    assert "backgroundTaskHost.exe" not in subjects and "googleapis.com" not in subjects
    blk = p.get(f"/reports/{did}/events?type=blocked_domain").json()
    assert len(blk) == 1 and blk[0]["subject"] == "facebook.com"
    assert p.get(f"/reports/{did}/events?type=invalid_type").status_code == 422
    other = ParentSession()
    other.login_ok()
    assert other.get(f"/reports/{did}/events").status_code == 404


def test_events_in_batch_duplicate_idempotency():
    p, child, dev = enrolled_parent()
    e1 = ev("app_stop", "chrome.exe", 60)
    r = push_events(dev, [e1, e1])
    assert r.status_code == 201
    assert r.json() == {"accepted": 1, "duplicates": 1}, r.text


def test_master_key_validation_whitespace_urlsafe_and_invalid(monkeypatch):
    import base64
    import secrets
    import pytest
    from app.security import _master_key

    good = base64.b64encode(secrets.token_bytes(32)).decode()
    monkeypatch.setenv("OGK_MASTER_KEY", f"  {good} \n")
    assert len(_master_key()) == 32

    good_url = base64.urlsafe_b64encode(secrets.token_bytes(32)).decode().rstrip("=")
    monkeypatch.setenv("OGK_MASTER_KEY", good_url)
    assert len(_master_key()) == 32

    bad_48 = secrets.token_urlsafe(48)
    monkeypatch.setenv("OGK_MASTER_KEY", bad_48)
    with pytest.raises(RuntimeError, match="32 bytes"):
        _master_key()


def test_child_audit_includes_command_payload_and_request_details():
    p, child, dev = enrolled_parent()
    did = dev["device_id"]
    c = TestClient(app)
    r = p.post("/commands", {"device_id": did, "type": "grant_extra", "payload": {"minutes": 25}})
    assert r.status_code == 201
    req = c.post("/device/requests", json={"type": "extra_time", "minutes": 25,
                                           "reason": "lam bai"}, headers=dev_headers(dev)).json()
    assert p.post(f"/requests/{req['id']}/decide", {"decision": "approved", "note": "ok"}).status_code == 200
    rows = c.get("/child/audit", headers=dev_headers(dev)).json()
    cmds = [a for a in rows if a["action"] == "command.create"]
    decs = [a for a in rows if a["action"] == "request.decide"]
    assert cmds and cmds[0]["new"]["payload"] == {"minutes": 25}
    assert decs and decs[0]["new"]["decision"] == "approved" and decs[0]["new"]["note"] == "ok"
