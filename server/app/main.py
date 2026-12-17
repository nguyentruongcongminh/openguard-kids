"""OGK-Server v2 — FastAPI app (kiến trúc đã duyệt 13/11/2026).

Phụ huynh: cookie session HttpOnly + CSRF (F5). Thiết bị: mã ghép đôi 8 ký tự,
access token 15 phút + refresh token, policy document có version + HMAC.
"""
import asyncio
import hmac
import os
import re
import sys
import time as time_mod
import uuid
from collections import defaultdict, deque
from contextlib import asynccontextmanager
from datetime import date as date_cls, datetime, time, timedelta, timezone

import pyotp
from fastapi import (Depends, FastAPI, Header, HTTPException, Query, Request,
                     Response, WebSocket, WebSocketDisconnect)
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))
from shared.contract import (APP_CATEGORIES, COMMAND_TYPES, EVENT_TYPES,  # noqa: E402
                             age_group_for, compute_age, is_background_domain,
                             is_never_blocked, is_system_process,
                             is_valid_domain, normalize_domain, validate_event)

from .models import (AuditLog, Base, Child, ChildRequest, Command, DailyUsage,  # noqa: E402
                     Device, DomainCategory, PairingCode, Parent, Policy,
                     UsageEvent, WebSession, SessionLocal, engine,
                     ensure_schema_migrations, get_db, utcnow)
from .policy import bump_policy, get_or_create_policy, issue_policy, seed_domain_categories
from .security import (decrypt_field, encrypt_field, hash_password, hash_token,  # noqa: E402
                       new_token, validate_master_key, verify_password)

SESSION_COOKIE = "ogk_session"
SESSION_HOURS = 12
ACCESS_MINUTES = 15
PAIRING_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789"
RETENTION_DAYS = 90
_DASHBOARD = os.path.join(os.path.dirname(__file__), "..", "..", "dashboard", "index.html")
_SHA256_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_APP_EXTS = (".exe", ".msi", ".bat", ".cmd", ".com", ".lnk", ".appx", ".msix")


def _iso_utc(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    s = dt.isoformat()
    return s if (s.endswith("Z") or "+" in s[10:]) else (s + "Z")


def _is_app_subject(raw: str) -> bool:
    s = str(raw or "").strip().lower()
    if not s:
        return False
    if any(s.endswith(ext) for ext in _APP_EXTS):
        return True
    return not is_valid_domain(s)


# ------------------------------------------------------------------ helpers
def audit(db, parent, actor, action, ip=None, old=None, new=None, role="parent"):
    db.add(AuditLog(parent_id=parent.id if parent else None, actor=actor, role=role,
                    action=action, ip=ip, old=old, new=new))


def client_ip(request: Request):
    return request.client.host if request.client else None


_rate_buckets: dict[str, dict[str, deque]] = defaultdict(lambda: defaultdict(deque))


def _rate_limit(bucket: str, ip: str, limit: int = 60, window: float = 60.0):
    now = time_mod.monotonic()
    q = _rate_buckets[bucket][ip or "?"]
    while q and now - q[0] > window:
        q.popleft()
    if len(q) >= limit:
        raise HTTPException(429, "too many attempts, try again later")
    q.append(now)


def rate_limit_login(ip: str):
    _rate_limit("login", ip, limit=60, window=60.0)


class WSManager:
    def __init__(self):
        self.conns: dict[int, set[WebSocket]] = {}
        self.loop = None

    async def connect(self, did, ws):
        await ws.accept()
        if self.loop is None:
            self.loop = asyncio.get_running_loop()
        self.conns.setdefault(did, set()).add(ws)

    def disconnect(self, did, ws):
        self.conns.get(did, set()).discard(ws)

    async def send(self, did, payload) -> bool:
        ok = False
        for ws in list(self.conns.get(did, [])):
            try:
                await ws.send_json(payload)
                ok = True
            except Exception:
                self.disconnect(did, ws)
        return ok

    async def close_device(self, did, code: int = 4401) -> None:
        for ws in list(self.conns.get(did, [])):
            try:
                await ws.close(code=code)
            except Exception:
                pass
            self.disconnect(did, ws)

    def send_sync(self, did, payload) -> bool:
        """Gửi từ endpoint đồng bộ (threadpool): đẩy coroutine lên event loop
        chính của server. Chưa có kết nối WS nào từng mở -> bỏ qua lặng lẽ
        (agent vẫn tự phát hiện bản mới ở nhịp heartbeat 60s)."""
        loop = self.loop
        if loop is None or loop.is_closed():
            return False
        try:
            asyncio.run_coroutine_threadsafe(self.send(did, payload), loop)
            return True
        except Exception:
            return False


manager = WSManager()


def _notify_policy(device_id: int, doc) -> None:
    """Đẩy thông báo policy mới qua WS để agent áp dụng NGAY (agent đã có
    sẵn xử lý 'policy_updated' -> sync_now). WS đứt thì heartbeat 60s vẫn
    là đường dự phòng, không lỗi gì."""
    manager.send_sync(device_id, {"type": "policy_updated",
                                  "version": (doc or {}).get("version")})


def cmd_dict(c: Command):
    return {"id": c.id, "device_id": c.device_id, "type": c.type,
            "payload": c.payload or {}, "status": c.status,
            "created_by": c.created_by,
            "created_at": _iso_utc(c.created_at)}


def req_dict(r: ChildRequest):
    return {"id": r.id, "device_id": r.device_id, "type": r.type, "minutes": r.minutes,
            "subject": r.subject, "reason": r.reason, "status": r.status,
            "decision_note": r.decision_note,
            "created_at": _iso_utc(r.created_at),
            "decided_at": _iso_utc(r.decided_at)}


def owned_child(db, parent, child_id) -> Child:
    c = db.query(Child).filter_by(id=child_id, parent_id=parent.id).first()
    if not c:
        raise HTTPException(404, "child not found")
    return c


def owned_device(db, parent, device_id) -> Device:
    dev = db.query(Device).join(Child).filter(
        Device.id == device_id, Child.parent_id == parent.id).first()
    if not dev:
        raise HTTPException(404, "device not found")
    return dev


# ------------------------------------------------------------------ auth deps
def get_session(request: Request, db: Session = Depends(get_db)):
    raw = request.cookies.get(SESSION_COOKIE)
    if not raw:
        raise HTTPException(401, "not logged in")
    sess = db.query(WebSession).filter_by(token_hash=hash_token(raw)).first()
    if not sess or sess.expires_at < utcnow():
        raise HTTPException(401, "session expired")
    parent = db.get(Parent, sess.parent_id)
    if not parent:
        raise HTTPException(401, "parent not found")
    return parent, sess


def require_parent(pair=Depends(get_session)):
    """Chỉ vai trò parent và admin được quản trị (chặn child-view, F5)."""
    parent, sess = pair
    if parent.role not in ("parent", "admin"):
        raise HTTPException(403, "parent role required")
    return parent, sess


def get_current_parent(pair=Depends(require_parent)):
    return pair[0]


def check_csrf(request: Request, sess: WebSession):
    got = str(request.headers.get("x-csrf-token") or "")
    expected = str(sess.csrf_token or "")
    if not got or not hmac.compare_digest(got, expected):
        raise HTTPException(403, "CSRF token missing/invalid")


def get_current_device(authorization: str | None = Header(default=None),
                       db: Session = Depends(get_db)) -> Device:
    token = ""
    if authorization and authorization.lower().startswith("bearer "):
        token = authorization[7:].strip()
    if not token:
        raise HTTPException(401, "missing device access token")
    dev = db.query(Device).filter_by(access_token_hash=hash_token(token), revoked=False).first()
    if not dev:
        raise HTTPException(401, "invalid device token")
    if dev.access_expires_at and dev.access_expires_at < utcnow():
        raise HTTPException(401, "access token expired")
    return dev


def cert_fingerprint():
    path = os.getenv("OGK_TLS_CERT", "")
    if not path or not os.path.exists(path):
        return None
    try:
        from cryptography import x509
        from cryptography.hazmat.primitives.serialization import Encoding
        data = open(path, "rb").read()
        try:
            cert = x509.load_pem_x509_certificate(data)
        except ValueError:
            from cryptography.hazmat.primitives.serialization import load_der_x509_certificate
            cert = load_der_x509_certificate(data)
        import hashlib
        return hashlib.sha256(cert.public_bytes(Encoding.DER)).hexdigest()
    except Exception:
        return None


def purge_old_data(db: Session) -> dict:
    now_utc = utcnow()
    cutoff_epoch = time_mod.time() - RETENTION_DAYS * 86400
    cutoff_dt = now_utc - timedelta(days=RETENTION_DAYS)
    cutoff_day = (datetime.now().date() - timedelta(days=RETENTION_DAYS)).isoformat()
    events = db.query(UsageEvent).filter(UsageEvent.ts_epoch < cutoff_epoch).delete()
    daily = db.query(DailyUsage).filter(DailyUsage.day < cutoff_day).delete()
    audits = db.query(AuditLog).filter(AuditLog.ts < cutoff_dt).delete()
    requests_del = db.query(ChildRequest).filter(ChildRequest.created_at < cutoff_dt).delete()
    sessions = db.query(WebSession).filter(WebSession.expires_at < now_utc).delete()
    codes = db.query(PairingCode).filter(PairingCode.expires_at < now_utc).delete()
    db.commit()
    return {"events_deleted": events, "daily_usage_deleted": daily,
            "audits_deleted": audits, "requests_deleted": requests_del,
            "sessions_deleted": sessions, "codes_deleted": codes}


# ------------------------------------------------------------------ lifespan
@asynccontextmanager
async def lifespan(app: FastAPI):
    validate_master_key()
    Base.metadata.create_all(bind=engine)
    ensure_schema_migrations(engine)
    db = SessionLocal()
    try:
        seed_domain_categories(db)
        # DEMO ONLY — đổi mật khẩu/xóa trước khi dùng thật: demo@ogk.local / Demo12345!
        if not db.query(Parent).filter_by(email="demo@ogk.local").first():
            p = Parent(email="demo@ogk.local", password_hash=hash_password("Demo12345!"))
            db.add(p)
            db.flush()
            db.add(Child(parent_id=p.id, name="Demo Child", dob=date_cls(2015, 1, 1)))
            db.commit()
        purge_old_data(db)
    finally:
        db.close()

    async def _retention_loop():
        while True:
            await asyncio.sleep(24 * 3600)
            d = SessionLocal()
            try:
                purge_old_data(d)
            except Exception:
                pass
            finally:
                d.close()

    task = asyncio.create_task(_retention_loop())
    yield
    task.cancel()


app = FastAPI(title="OpenGuard Kids Server v2", lifespan=lifespan)


@app.get("/")
def dashboard():
    if os.path.exists(_DASHBOARD):
        return FileResponse(_DASHBOARD)
    return {"service": "OpenGuard Kids Server v2"}


@app.get("/health")
def health():
    return {"ok": True}


# ------------------------------------------------------------------ schemas
class RegisterIn(BaseModel):
    email: str
    password: str = Field(min_length=10)  # F5: tối thiểu 10 ký tự
    enable_totp: bool = False


class LoginIn(BaseModel):
    email: str
    password: str
    totp: str | None = None


class ChildIn(BaseModel):
    name: str
    dob: date_cls | None = None


class PairingCodeIn(BaseModel):
    child_id: int


class RedeemIn(BaseModel):
    code: str
    device_name: str
    fingerprint: str = ""


class RefreshIn(BaseModel):
    refresh_token: str


class TimePolicyIn(BaseModel):
    quota_weekday_min: int | None = None
    quota_weekend_min: int | None = None
    schedule: list | None = None
    warn_at_min: list | None = None
    grace_sec: int | None = None
    group_budgets_min: dict | None = None


class AppRuleIn(BaseModel):
    name: str
    sha256: str | None = None
    action: str = "block"
    category: str = "khac"
    windows: list = []
    daily_cap_min: int | None = None


class WebRuleIn(BaseModel):
    domain: str
    action: str = "block"


class WebSettingsIn(BaseModel):
    category_policy: dict | None = None
    safesearch: bool | None = None
    never_block: list | None = None


class CommandIn(BaseModel):
    device_id: int
    type: str
    payload: dict = {}


class DecideIn(BaseModel):
    decision: str  # approved | rejected
    note: str | None = None


class HeartbeatIn(BaseModel):
    used_today_sec: int | None = None
    policy_version: int | None = None
    status: str | None = None
    date: str | None = None


class EventsIn(BaseModel):
    events: list[dict]


class AlertIn(BaseModel):
    kind: str
    detail: dict = {}


class DeviceRequestIn(BaseModel):
    type: str  # extra_time | false_block
    minutes: int | None = None
    subject: str | None = None
    reason: str = ""


class ChangePasswordIn(BaseModel):
    old_password: str
    new_password: str = Field(min_length=10)


class TotpSetupIn(BaseModel):
    password: str


class TotpEnableIn(BaseModel):
    password: str
    secret: str
    code: str


class TotpDisableIn(BaseModel):
    password: str
    totp: str | None = None


# ------------------------------------------------------------------ auth routes
@app.post("/auth/register", status_code=201)
def register(body: RegisterIn, request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    _rate_limit("register", ip, limit=60, window=60.0)
    email = body.email.strip().lower()
    if "@" not in email or "." not in email.split("@", 1)[-1]:
        raise HTTPException(422, "invalid email")
    if db.query(Parent).filter_by(email=email).first():
        raise HTTPException(409, "email exists")
    secret = pyotp.random_base32() if body.enable_totp else None
    p = Parent(email=email, password_hash=hash_password(body.password),
               totp_secret_enc=encrypt_field(secret) if secret else None)
    db.add(p)
    db.flush()
    audit(db, p, p.email, "auth.register", ip)
    db.commit()
    uri = pyotp.TOTP(secret).provisioning_uri(name=p.email, issuer_name="OpenGuardKids") if secret else None
    return {"id": p.id, "email": p.email, "totp_uri": uri}


@app.post("/auth/login")
def login(body: LoginIn, request: Request, response: Response, db: Session = Depends(get_db)):
    ip = client_ip(request)
    rate_limit_login(ip)
    email = body.email.strip().lower()
    p = db.query(Parent).filter_by(email=email).first()
    if p and p.locked_until and p.locked_until > utcnow():
        raise HTTPException(423, "account temporarily locked (too many failed attempts)")
    ok = bool(p) and verify_password(body.password, p.password_hash)
    if ok and p.totp_secret_enc:
        secret = decrypt_field(p.totp_secret_enc)
        ok = bool(body.totp) and pyotp.TOTP(secret).verify(body.totp, valid_window=1)
    if not ok:
        if p:
            p.failed_attempts = (p.failed_attempts or 0) + 1
            if p.failed_attempts >= 5:  # F5: khóa tạm 15 phút sau 5 lần sai
                p.locked_until = utcnow() + timedelta(minutes=15)
                p.failed_attempts = 0
            audit(db, p, email, "auth.login_failed", ip)
            db.commit()
        raise HTTPException(401, "invalid credentials")
    p.failed_attempts = 0
    p.locked_until = None
    raw = new_token()
    sess = WebSession(token_hash=hash_token(raw), parent_id=p.id, csrf_token=new_token(16),
                      ip=ip, expires_at=utcnow() + timedelta(hours=SESSION_HOURS))
    db.add(sess)
    audit(db, p, p.email, "auth.login", ip)
    db.commit()
    sec_env = os.getenv("OGK_SECURE_COOKIES", "").strip().lower()
    if sec_env in ("1", "true"):
        secure_cookie = True
    elif sec_env in ("0", "false"):
        secure_cookie = False
    else:
        secure_cookie = request.url.scheme == "https"
    response.set_cookie(SESSION_COOKIE, raw, max_age=SESSION_HOURS * 3600, httponly=True,
                        samesite="lax", secure=secure_cookie, path="/")
    return {"id": p.id, "email": p.email, "role": p.role, "csrf_token": sess.csrf_token,
            "totp_enabled": bool(p.totp_secret_enc),
            "server_cert_fingerprint": cert_fingerprint()}


@app.post("/auth/logout")
def logout(request: Request, response: Response, pair=Depends(get_session),
           db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    db.delete(sess)  # hủy phiên phía server
    audit(db, parent, parent.email, "auth.logout", client_ip(request))
    db.commit()
    response.delete_cookie(SESSION_COOKIE, path="/")
    return {"ok": True}


@app.get("/auth/me")
def me(pair=Depends(get_session)):
    parent, sess = pair
    return {"id": parent.id, "email": parent.email, "role": parent.role,
            "csrf_token": sess.csrf_token,
            "totp_enabled": bool(parent.totp_secret_enc),
            "server_cert_fingerprint": cert_fingerprint()}


@app.post("/auth/change-password")
def change_password(body: ChangePasswordIn, request: Request, pair=Depends(require_parent),
                    db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    if not verify_password(body.old_password, parent.password_hash):
        raise HTTPException(401, "current password incorrect")
    parent.password_hash = hash_password(body.new_password)
    audit(db, parent, parent.email, "auth.password_change", client_ip(request))
    db.commit()
    return {"ok": True}


@app.post("/auth/totp/setup")
def totp_setup(body: TotpSetupIn, request: Request, pair=Depends(require_parent)):
    parent, sess = pair
    check_csrf(request, sess)
    if not verify_password(body.password, parent.password_hash):
        raise HTTPException(401, "password incorrect")
    secret = pyotp.random_base32()
    uri = pyotp.TOTP(secret).provisioning_uri(name=parent.email, issuer_name="OpenGuardKids")
    return {"secret": secret, "totp_uri": uri}


@app.post("/auth/totp/enable")
def totp_enable(body: TotpEnableIn, request: Request, pair=Depends(require_parent),
                db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    if not verify_password(body.password, parent.password_hash):
        raise HTTPException(401, "password incorrect")
    sec = body.secret.strip().upper()
    if not sec or not pyotp.TOTP(sec).verify(body.code.strip(), valid_window=1):
        raise HTTPException(400, "invalid TOTP code")
    parent.totp_secret_enc = encrypt_field(sec)
    audit(db, parent, parent.email, "auth.totp_enabled", client_ip(request))
    db.commit()
    return {"ok": True, "totp_enabled": True}


@app.post("/auth/totp/disable")
def totp_disable(body: TotpDisableIn, request: Request, pair=Depends(require_parent),
                 db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    if not verify_password(body.password, parent.password_hash):
        raise HTTPException(401, "password incorrect")
    if parent.totp_secret_enc:
        secret = decrypt_field(parent.totp_secret_enc)
        if not body.totp or not pyotp.TOTP(secret).verify(body.totp.strip(), valid_window=1):
            raise HTTPException(400, "invalid TOTP code")
    parent.totp_secret_enc = None
    audit(db, parent, parent.email, "auth.totp_disabled", client_ip(request))
    db.commit()
    return {"ok": True, "totp_enabled": False}


def _child_dict(c: Child, devices: list | None = None) -> dict:
    age = compute_age(c.dob)
    out = {
        "id": c.id,
        "name": c.name,
        "dob": str(c.dob) if c.dob else None,
        "age": age,
        "age_group": age_group_for(age),
    }
    if devices is not None:
        out["devices"] = devices
    return out


# ------------------------------------------------------------------ children
@app.post("/children", status_code=201)
def create_child(body: ChildIn, request: Request, pair=Depends(require_parent),
                 db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    name = body.name.strip()
    if not name:
        raise HTTPException(422, "child name required")
    if body.dob and body.dob > datetime.now().date():
        raise HTTPException(422, "dob cannot be in the future")
    c = Child(parent_id=parent.id, name=name, dob=body.dob)
    db.add(c)
    db.flush()
    audit(db, parent, parent.email, "child.create", client_ip(request),
          new={"name": name, "dob": str(body.dob) if body.dob else None})
    db.commit()
    db.refresh(c)
    return _child_dict(c)


@app.put("/children/{child_id}")
def update_child(child_id: int, body: ChildIn, request: Request,
                 pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    c = owned_child(db, parent, child_id)
    name = body.name.strip()
    if not name:
        raise HTTPException(422, "child name required")
    if body.dob and body.dob > datetime.now().date():
        raise HTTPException(422, "dob cannot be in the future")
    old = {"name": c.name, "dob": str(c.dob) if c.dob else None}
    c.name = name
    c.dob = body.dob
    new = {"name": c.name, "dob": str(c.dob) if c.dob else None}
    audit(db, parent, parent.email, "child.update", client_ip(request), old=old, new=new)
    db.commit()
    db.refresh(c)
    return _child_dict(c)


@app.get("/children")
def list_children(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    now = utcnow()
    out = []
    for c in db.query(Child).filter_by(parent_id=parent.id):
        devs = []
        for d in db.query(Device).filter_by(child_id=c.id):
            online = (not d.revoked and d.last_seen is not None
                      and (now - d.last_seen).total_seconds() <= 180)
            devs.append({
                "id": d.id, "name": d.name, "revoked": d.revoked,
                "last_seen": _iso_utc(d.last_seen),
                "online": online,
                "last_used_today_sec": d.last_used_today_sec,
                "last_policy_version": d.last_policy_version,
                "last_status": d.last_status,
            })
        out.append(_child_dict(c, devices=devs))
    return out


@app.delete("/children/{child_id}/data")
async def delete_child_data(child_id: int, request: Request, pair=Depends(require_parent),
                            db: Session = Depends(get_db)):
    """Nút 'Xóa toàn bộ dữ liệu của con tôi': xóa trên server + lệnh wipe_cache xuống agent."""
    parent, sess = pair
    check_csrf(request, sess)
    child = owned_child(db, parent, child_id)
    devices = db.query(Device).filter_by(child_id=child.id).all()
    ev_deleted = req_deleted = 0
    cmds = []
    for d in devices:
        ev_deleted += db.query(UsageEvent).filter_by(device_id=d.id).delete()
        req_deleted += db.query(ChildRequest).filter_by(device_id=d.id).delete()
        db.query(DailyUsage).filter_by(device_id=d.id).delete()
        d.last_used_today_sec = 0
        cmd = Command(device_id=d.id, type="wipe_cache", payload={}, created_by=parent.email)
        db.add(cmd)
        db.flush()
        cmds.append((d.id, cmd))
    audit(db, parent, parent.email, "child.data_deleted", client_ip(request),
          new={"events_deleted": ev_deleted, "requests_deleted": req_deleted})
    db.commit()
    for did, cmd in cmds:
        sent = await manager.send(did, {"type": "command", "command": cmd_dict(cmd)})
        if sent:
            cmd.status = "sent"
    db.commit()
    return {"events_deleted": ev_deleted, "requests_deleted": req_deleted,
            "devices_notified": len(devices)}


# ------------------------------------------------------------------ pairing
@app.post("/pairing-codes", status_code=201)
def create_pairing_code(body: PairingCodeIn, request: Request, pair=Depends(require_parent),
                        db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    child = owned_child(db, parent, body.child_id)
    import secrets as _secrets
    code = "".join(_secrets.choice(PAIRING_ALPHABET) for _ in range(8))
    row = PairingCode(code_hash=hash_token(code), parent_id=parent.id, child_id=child.id,
                      expires_at=utcnow() + timedelta(minutes=10))
    db.add(row)
    audit(db, parent, parent.email, "pairing.create", client_ip(request),
          new={"child_id": child.id})
    db.commit()
    return {"code": code, "expires_in_sec": 600, "child_id": child.id}


@app.post("/pairing/redeem", status_code=201)
def redeem_pairing(body: RedeemIn, request: Request, db: Session = Depends(get_db)):
    _rate_limit("pairing_redeem", client_ip(request), limit=60, window=60.0)
    row = db.query(PairingCode).filter_by(code_hash=hash_token(body.code.strip().upper())).first()
    if not row or row.used_at is not None:
        raise HTTPException(404, "pairing code not found or already used")
    if row.expires_at < utcnow():
        raise HTTPException(410, "pairing code expired")
    parent = db.get(Parent, row.parent_id)
    child = db.get(Child, row.child_id)
    policy_key = uuid.uuid4().hex + uuid.uuid4().hex  # khóa HMAC của policy: 64 hex = 32 byte
    access, refresh = new_token(), new_token()
    dev = Device(child_id=child.id, name=body.device_name, fingerprint=body.fingerprint,
                 access_token_hash=hash_token(access),
                 access_expires_at=utcnow() + timedelta(minutes=ACCESS_MINUTES),
                 refresh_token_hash=hash_token(refresh),
                 policy_key_enc=encrypt_field(policy_key))
    db.add(dev)
    db.flush()
    get_or_create_policy(db, dev)
    row.used_at = utcnow()
    # Điểm ghi nhận sự đồng ý của cha mẹ theo Nghị định 13/2023 (mục 2.3 của đề).
    audit(db, parent, parent.email, "consent.pairing", client_ip(request), role="parent",
          new={"device_id": dev.id, "child_id": child.id, "fingerprint": body.fingerprint})
    db.commit()
    return {"device_id": dev.id, "child_id": child.id, "child_name": child.name,
            "access_token": access, "refresh_token": refresh,
            "access_expires_in": ACCESS_MINUTES * 60, "policy_key": policy_key,
            "server_cert_fingerprint": cert_fingerprint()}


@app.post("/device/refresh")
def device_refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)):
    _rate_limit("device_refresh", client_ip(request), limit=60, window=60.0)
    dev = db.query(Device).filter_by(refresh_token_hash=hash_token(body.refresh_token),
                                     revoked=False).first()
    if not dev:
        raise HTTPException(401, "invalid refresh token")
    access = new_token()
    dev.access_token_hash = hash_token(access)
    dev.access_expires_at = utcnow() + timedelta(minutes=ACCESS_MINUTES)
    dev.last_seen = utcnow()
    db.commit()
    return {"access_token": access, "access_expires_in": ACCESS_MINUTES * 60}


@app.post("/devices/{device_id}/revoke")
async def revoke_device(device_id: int, request: Request, pair=Depends(require_parent),
                        db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)
    dev.revoked = True
    dev.access_token_hash = None
    dev.refresh_token_hash = None
    audit(db, parent, parent.email, "device.revoke", client_ip(request),
          new={"device_id": device_id})
    db.commit()
    await manager.close_device(device_id, code=4401)
    return {"revoked": device_id}


# ------------------------------------------------------------------ device API
@app.post("/device/heartbeat")
def heartbeat(body: HeartbeatIn, dev: Device = Depends(get_current_device),
              db: Session = Depends(get_db)):
    dev.last_seen = utcnow()
    if body.used_today_sec is not None:
        used_sec = max(0, int(body.used_today_sec))
        dev.last_used_today_sec = used_sec
        day_str = datetime.now().date().isoformat()
        if body.date:
            try:
                day_str = datetime.strptime(body.date[:10], "%Y-%m-%d").date().isoformat()
            except ValueError:
                pass
        du = db.query(DailyUsage).filter_by(device_id=dev.id, day=day_str).first()
        if du is None:
            db.add(DailyUsage(device_id=dev.id, day=day_str, used_sec=used_sec))
        else:
            du.used_sec = used_sec
    if body.policy_version is not None:
        dev.last_policy_version = int(body.policy_version)
    if body.status is not None:
        dev.last_status = str(body.status)[:32]
    row = get_or_create_policy(db, dev)
    cmds = db.query(Command).filter_by(device_id=dev.id, status="pending").order_by(Command.id).all()
    out = [cmd_dict(c) for c in cmds]
    for c in cmds:
        c.status = "sent"
    db.commit()
    return {"server_time": time_mod.time(), "latest_policy_version": row.version,
            "pending_commands": out}


@app.get("/device/policy")
def device_policy(dev: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    dev.last_seen = utcnow()
    db.commit()
    return issue_policy(db, dev)


@app.post("/device/events", status_code=201)
def push_events(body: EventsIn, dev: Device = Depends(get_current_device),
                db: Session = Depends(get_db)):
    accepted = duplicates = 0
    seen_ids: set[str] = set()
    for raw in body.events:
        try:
            ev = validate_event(raw)
        except ValueError as exc:
            raise HTTPException(422, f"invalid event: {exc}")
        eid = ev["event_id"]
        if eid in seen_ids or db.query(UsageEvent).filter_by(event_id=eid).first():
            duplicates += 1  # idempotency: sự kiện đã nhận rồi thì không đếm hai lần
            continue
        seen_ids.add(eid)
        db.add(UsageEvent(event_id=eid, device_id=dev.id, child_id=dev.child_id,
                          type=ev["type"], subject=ev["subject"],
                          duration_sec=ev["duration_sec"], policy_id=ev["policy_id"],
                          ts_epoch=ev["ts"]))
        accepted += 1
    dev.last_seen = utcnow()
    db.commit()
    return {"accepted": accepted, "duplicates": duplicates}


@app.post("/device/alerts", status_code=201)
def device_alert(body: AlertIn, dev: Device = Depends(get_current_device),
                 db: Session = Depends(get_db)):
    audit(db, dev.child.parent, f"device:{dev.id}", f"alert.{body.kind}", None,
          new=body.detail, role="device")
    db.commit()
    return {"ok": True}


@app.post("/device/commands/{command_id}/ack")
def command_ack(command_id: int, dev: Device = Depends(get_current_device),
                db: Session = Depends(get_db)):
    c = db.get(Command, command_id)
    if not c or c.device_id != dev.id:
        raise HTTPException(404, "command not found")
    c.status = "done"
    c.ack_at = utcnow()
    db.commit()
    return {"id": c.id, "status": c.status}


@app.post("/device/requests", status_code=201)
def device_create_request(body: DeviceRequestIn, dev: Device = Depends(get_current_device),
                          db: Session = Depends(get_db)):
    if body.type not in ("extra_time", "false_block"):
        raise HTTPException(422, "unknown request type")
    minutes = body.minutes
    if body.type == "extra_time":
        if minutes is None or not (1 <= int(minutes) <= 480):
            raise HTTPException(422, "minutes must be between 1 and 480")
        minutes = int(minutes)
    r = ChildRequest(device_id=dev.id, type=body.type, minutes=minutes,
                     subject=(body.subject or "").strip()[:255] or None,
                     reason=(body.reason or "")[:500])
    db.add(r)
    db.commit()
    db.refresh(r)
    return req_dict(r)


@app.get("/device/requests")
def device_list_requests(dev: Device = Depends(get_current_device),
                         db: Session = Depends(get_db)):
    rows = (db.query(ChildRequest).filter_by(device_id=dev.id)
            .order_by(ChildRequest.id.desc()).limit(50).all())
    return [req_dict(r) for r in rows]


def _daily_report(db: Session, device_id: int, d: date_cls) -> dict:
    start = datetime.combine(d, time.min).timestamp()
    end = start + 86400
    evs = (db.query(UsageEvent)
           .filter(UsageEvent.device_id == device_id,
                   UsageEvent.ts_epoch >= start, UsageEvent.ts_epoch < end).all())
    by_app: dict[str, float] = {}
    by_domain: dict[str, int] = {}
    hourly_sec = [0.0] * 24
    blocks = {"blocked_app": 0, "blocked_domain": 0}
    counts = {"quota_warning": 0, "locked": 0}
    for e in evs:
        if e.type == "app_stop" and not is_system_process(e.subject):
            dur = max(0.0, float(e.duration_sec or 0))
            by_app[e.subject] = by_app.get(e.subject, 0.0) + dur
            try:
                rem = min(dur, 86400.0)
                cursor = min(float(e.ts_epoch), end)
                while rem > 0 and cursor > start:
                    hr = min(23, max(0, int((cursor - start) // 3600)))
                    hr_start = start + hr * 3600
                    avail = cursor - hr_start
                    if avail <= 0:
                        cursor = hr_start - 1e-6
                        continue
                    take = min(rem, avail)
                    hourly_sec[hr] += take
                    rem -= take
                    cursor = hr_start
                if rem > 0:
                    hourly_sec[0] += rem
            except Exception:
                pass
        elif e.type == "domain_query" and not is_background_domain(e.subject):
            by_domain[e.subject] = by_domain.get(e.subject, 0) + 1
        elif e.type in blocks:
            blocks[e.type] += 1
        elif e.type in counts:
            counts[e.type] += 1
    du = db.query(DailyUsage).filter_by(device_id=device_id, day=str(d)).first()
    screen_min = round(du.used_sec / 60, 1) if du is not None else None
    top_apps = sorted(by_app.items(), key=lambda kv: -kv[1])[:10]
    top_domains = sorted(by_domain.items(), key=lambda kv: -kv[1])[:10]
    return {"device_id": device_id, "date": str(d),
            "screen_time_minutes": screen_min,
            "total_app_minutes": round(sum(by_app.values()) / 60, 2),
            "hourly_minutes": [round(min(3600.0, s) / 60, 1) for s in hourly_sec],
            "top_apps": [{"app": k, "minutes": round(v / 60, 2)} for k, v in top_apps],
            "top_domains": [{"domain": k, "queries": v} for k, v in top_domains],
            "blocks": blocks, "counts": counts, "event_count": len(evs)}


@app.get("/child/summary")
def child_summary(dev: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    """Màn hình của trẻ (NT5): cùng dữ liệu phụ huynh thấy, cho chính thiết bị này."""
    return _daily_report(db, dev.id, datetime.now().date())


@app.get("/child/week")
def child_week(dev: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    """Báo cáo tuần vai trò child-view (NT5): cùng dữ liệu phụ huynh thấy."""
    end_d = datetime.now().date()
    days = []
    for i in range(6, -1, -1):
        d = end_d - timedelta(days=i)
        rep = _daily_report(db, dev.id, d)
        days.append({"date": str(d), "total_app_minutes": rep["total_app_minutes"],
                     "screen_time_minutes": rep["screen_time_minutes"],
                     "blocks": rep["blocks"]})
    return {"device_id": dev.id, "days": days}


def _mask_ip(ip):
    """Che IP trong góc nhìn của trẻ (NT5 + F4.4): trẻ đối chiếu được "thay
    đổi đến từ mạng nào" (IPv4 giữ 2 octet đầu, IPv6 giữ /32) mà không lộ
    địa chỉ đầy đủ của phụ huynh."""
    if not ip:
        return None
    if ":" in ip:
        parts = ip.split(":")
        return ":".join(parts[:2]) + "::…"
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.x.x"
    return ip


@app.get("/child/audit")
def child_audit(dev: Device = Depends(get_current_device), db: Session = Depends(get_db)):
    """Trẻ xem được nhật ký thay đổi luật của phụ huynh (NT5/F4): cả giá trị
    cũ và mới; IP đã che một phần (xem _mask_ip)."""
    rows = (db.query(AuditLog)
            .filter(AuditLog.parent_id == dev.child.parent_id,
                    AuditLog.action.like("policy.%"))
            .order_by(AuditLog.id.desc()).limit(100).all())
    more = (db.query(AuditLog)
            .filter(AuditLog.parent_id == dev.child.parent_id,
                    AuditLog.action.in_(["command.create", "request.decide",
                                         "consent.pairing", "child.data_deleted"]))
            .order_by(AuditLog.id.desc()).limit(50).all())
    seen, out = set(), []
    for a in sorted(rows + more, key=lambda x: -x.id):
        if a.id in seen:
            continue
        seen.add(a.id)
        out.append({"actor": a.actor, "action": a.action, "old": a.old,
                    "new": a.new, "ip": _mask_ip(a.ip),
                    "ts": _iso_utc(a.ts)})
    return out


# ------------------------------------------------------------------ parent: policy
@app.get("/policy/{device_id}")
def get_policy_ep(device_id: int, parent: Parent = Depends(get_current_parent),
                  db: Session = Depends(get_db)):
    dev = owned_device(db, parent, device_id)
    return issue_policy(db, dev)


def _audit_fn(db, parent, actor, action, ip, old, new):
    audit(db, parent, actor, action, ip, old, new)
    db.commit()


@app.put("/policy/{device_id}/time")
def put_time_policy(device_id: int, body: TimePolicyIn, request: Request,
                    pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)
    from shared.contract import validate_schedule
    if body.schedule is not None and not validate_schedule(body.schedule):
        raise HTTPException(422, "schedule must be a 7x48 matrix of 0/1")
    for field in ("quota_weekday_min", "quota_weekend_min", "grace_sec"):
        val = getattr(body, field)
        if val is not None and val < 0:
            raise HTTPException(422, f"{field} must be non-negative")
    if body.group_budgets_min is not None:
        for k, v in body.group_budgets_min.items():
            if k not in APP_CATEGORIES:
                raise HTTPException(422, f"unknown app category: {k}")
            if v is not None and (not isinstance(v, (int, float)) or v < 0):
                raise HTTPException(422, f"invalid budget for {k}")

    def mutate(doc):
        t = doc.setdefault("time", {})
        for k, v in body.model_dump(exclude_none=True).items():
            t[k] = v
    doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
    _notify_policy(dev.id, doc)
    return doc


@app.post("/policy/{device_id}/apps", status_code=201)
def add_app_rule(device_id: int, body: AppRuleIn, request: Request,
                 pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)
    if body.action not in ("block", "allow"):
        raise HTTPException(422, "action must be block|allow")
    if body.category not in APP_CATEGORIES:
        raise HTTPException(422, f"category must be one of {APP_CATEGORIES}")
    sha = (body.sha256 or "").strip().lower() or None
    if sha is not None and not _SHA256_RE.match(sha):
        raise HTTPException(422, "sha256 must be 64 hex characters")
    if body.daily_cap_min is not None and body.daily_cap_min < 0:
        raise HTTPException(422, "daily_cap_min must be non-negative")
    name = body.name.strip().lower()
    if not name:
        raise HTTPException(422, "app name required")
    rule = {**body.model_dump(), "id": uuid.uuid4().hex[:8],
            "name": name, "sha256": sha, "set_at": utcnow().isoformat() + "Z"}

    def mutate(doc):
        doc.setdefault("apps", []).append(rule)
    doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
    _notify_policy(dev.id, doc)
    return rule


@app.delete("/policy/{device_id}/apps/{rule_id}")
def delete_app_rule(device_id: int, rule_id: str, request: Request,
                    pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)

    def mutate(doc):
        doc["apps"] = [r for r in doc.get("apps", []) if r.get("id") != rule_id]
    doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
    _notify_policy(dev.id, doc)
    return {"deleted": rule_id}


@app.post("/policy/{device_id}/web", status_code=201)
def add_web_rule(device_id: int, body: WebRuleIn, request: Request,
                 pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)
    if body.action not in ("block", "allow"):
        raise HTTPException(422, "action must be block|allow")
    dom = normalize_domain(body.domain)
    if not dom or not is_valid_domain(dom):
        raise HTTPException(422, "invalid domain")
    if body.action == "block":
        row = get_or_create_policy(db, dev)
        if is_never_blocked(dom, row.document.get("web", {}).get("never_block", [])):
            raise HTTPException(400, "domain is on the never-block list (NT6) and cannot be blocked")
    rule = {"id": uuid.uuid4().hex[:8], "domain": dom, "action": body.action,
            "set_at": utcnow().isoformat() + "Z"}

    def mutate(doc):
        doc.setdefault("web", {}).setdefault("rules", []).append(rule)
    doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
    _notify_policy(dev.id, doc)
    return rule


@app.delete("/policy/{device_id}/web/{rule_id}")
def delete_web_rule(device_id: int, rule_id: str, request: Request,
                    pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)

    def mutate(doc):
        web = doc.setdefault("web", {})
        web["rules"] = [r for r in web.get("rules", []) if r.get("id") != rule_id]
    doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
    _notify_policy(dev.id, doc)
    return {"deleted": rule_id}


@app.put("/policy/{device_id}/web-settings")
def put_web_settings(device_id: int, body: WebSettingsIn, request: Request,
                     pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    dev = owned_device(db, parent, device_id)
    from shared.contract import DOMAIN_CATEGORIES
    if body.category_policy is not None:
        for k, v in body.category_policy.items():
            if k not in DOMAIN_CATEGORIES or v not in ("allow", "block"):
                raise HTTPException(422, f"invalid category policy entry: {k}={v}")

    def mutate(doc):
        web = doc.setdefault("web", {})
        if body.category_policy is not None:
            web.setdefault("category_policy", {}).update(body.category_policy)
        if body.safesearch is not None:
            web["safesearch"] = body.safesearch
        if body.never_block is not None:
            web["never_block"] = sorted({normalize_domain(d) for d in body.never_block if normalize_domain(d)})
    doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
    _notify_policy(dev.id, doc)
    return doc


# ------------------------------------------------------------------ parent: commands/requests/reports/audit
@app.post("/commands", status_code=201)
async def create_command(body: CommandIn, request: Request, pair=Depends(require_parent),
                         db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    if body.type not in COMMAND_TYPES:
        raise HTTPException(422, f"unknown command type; allowed: {COMMAND_TYPES}")
    payload = dict(body.payload or {})
    if body.type == "grant_extra":
        mins = payload.get("minutes", 15)
        if not isinstance(mins, (int, float)) or isinstance(mins, bool) or not (1 <= int(mins) <= 480):
            raise HTTPException(422, "grant_extra minutes must be between 1 and 480")
        payload["minutes"] = int(mins)
    dev = owned_device(db, parent, body.device_id)
    c = Command(device_id=dev.id, type=body.type, payload=payload,
                created_by=parent.email)
    db.add(c)
    db.flush()
    audit(db, parent, parent.email, "command.create", client_ip(request),
          new={"device_id": dev.id, "type": body.type, "payload": payload})
    db.commit()
    db.refresh(c)
    sent = await manager.send(dev.id, {"type": "command", "command": cmd_dict(c)})
    if sent:
        c.status = "sent"
        db.commit()
    return {**cmd_dict(c), "ws_sent": sent}


@app.get("/requests")
def list_requests(status: str | None = None,
                  limit: int = Query(default=100, ge=1, le=500),
                  offset: int = Query(default=0, ge=0),
                  parent: Parent = Depends(get_current_parent),
                  db: Session = Depends(get_db)):
    q = (db.query(ChildRequest).join(Device).join(Child)
         .filter(Child.parent_id == parent.id))
    if status:
        q = q.filter(ChildRequest.status == status)
    return [req_dict(r) for r in q.order_by(ChildRequest.id.desc()).offset(offset).limit(limit)]


@app.post("/requests/{req_id}/decide")
async def decide_request(req_id: int, body: DecideIn, request: Request,
                         pair=Depends(require_parent), db: Session = Depends(get_db)):
    parent, sess = pair
    check_csrf(request, sess)
    if body.decision not in ("approved", "rejected"):
        raise HTTPException(422, "decision must be approved|rejected")
    r = (db.query(ChildRequest).join(Device).join(Child)
         .filter(ChildRequest.id == req_id, Child.parent_id == parent.id).first())
    if not r:
        raise HTTPException(404, "request not found")
    if r.status != "pending":
        raise HTTPException(409, "already decided")
    r.status = body.decision
    r.decision_note = body.note
    r.decided_at = utcnow()
    followup_rows = []
    if body.decision == "approved" and r.type == "extra_time" and r.minutes:
        c = Command(device_id=r.device_id, type="grant_extra",
                    payload={"minutes": r.minutes}, created_by=parent.email)
        db.add(c)
        db.flush()
        followup_rows.append(c)
    if body.decision == "approved" and r.type == "false_block" and r.subject:
        raw_subj = r.subject.strip()
        is_app = _is_app_subject(raw_subj)
        subj = raw_subj.lower() if is_app else normalize_domain(raw_subj)
        dev = db.get(Device, r.device_id)

        def mutate(doc, subj=subj, is_app=is_app):
            if not is_app:
                rules = doc.setdefault("web", {}).setdefault("rules", [])
                rules[:] = [x for x in rules if not (
                    normalize_domain(x.get("domain")) == subj and x.get("action") == "block")]
                rules.append(
                    {"id": uuid.uuid4().hex[:8], "domain": subj, "action": "allow",
                     "set_at": utcnow().isoformat() + "Z"})
            else:
                apps = doc.setdefault("apps", [])
                # Gỡ các luật block cũ cùng tên (nếu không gỡ, controller khớp
                # luật đầu tiên nên luật allow nối cuối sẽ bị vô hiệu).
                apps[:] = [x for x in apps if not (
                    str(x.get("name", "")).lower() == subj and x.get("action") == "block")]
                if not any(str(x.get("name", "")).lower() == subj and x.get("action") == "allow"
                           for x in apps):
                    apps.append(
                        {"id": uuid.uuid4().hex[:8], "name": subj, "sha256": None,
                         "action": "allow", "category": "khac", "windows": [],
                         "daily_cap_min": None,
                         "set_at": utcnow().isoformat() + "Z"})
        doc = bump_policy(db, dev, mutate, parent.email, client_ip(request), _audit_fn)
        _notify_policy(dev.id, doc)
    audit(db, parent, parent.email, "request.decide", client_ip(request),
          new={"request_id": req_id, "decision": body.decision, "type": r.type,
               "minutes": r.minutes, "subject": r.subject, "note": body.note})
    db.commit()
    followups = []
    for c in followup_rows:
        cd = cmd_dict(c)
        sent = await manager.send(r.device_id, {"type": "command", "command": cd})
        if sent:
            c.status = "sent"
            cd["status"] = "sent"
        followups.append(cd)
    if followup_rows:
        db.commit()
    await manager.send(r.device_id, {"type": "request_decided", "request": req_dict(r)})
    return {**req_dict(r), "followup_commands": followups}


def _parse_date_param(value: str | None) -> date_cls:
    if not value:
        return datetime.now().date()
    try:
        return datetime.strptime(value, "%Y-%m-%d").date()
    except ValueError:
        raise HTTPException(422, "invalid date format, expected YYYY-MM-DD")


@app.get("/reports/{device_id}")
def report_daily(device_id: int, date: str | None = Query(default=None),
                 parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    dev = owned_device(db, parent, device_id)
    d = _parse_date_param(date)
    out = _daily_report(db, dev.id, d)
    out["requests"] = [req_dict(r) for r in db.query(ChildRequest)
                       .filter_by(device_id=dev.id).order_by(ChildRequest.id.desc()).limit(20)]
    local_start = datetime.combine(d, time.min).astimezone()
    local_end = datetime.combine(d + timedelta(days=1), time.min).astimezone()
    utc_start = local_start.astimezone(timezone.utc).replace(tzinfo=None)
    utc_end = local_end.astimezone(timezone.utc).replace(tzinfo=None)
    out["requests_day"] = [
        req_dict(r) for r in db.query(ChildRequest)
        .filter(ChildRequest.device_id == dev.id,
                ChildRequest.created_at >= utc_start,
                ChildRequest.created_at < utc_end)
        .order_by(ChildRequest.id.desc()).all()
    ]
    return out


@app.get("/reports/{device_id}/events")
def report_events(device_id: int,
                  date: str | None = Query(default=None),
                  type: str | None = Query(default=None),
                  limit: int = Query(default=100, ge=1, le=200),
                  offset: int = Query(default=0, ge=0),
                  parent: Parent = Depends(get_current_parent),
                  db: Session = Depends(get_db)):
    dev = owned_device(db, parent, device_id)
    if type is not None and type != "" and type not in EVENT_TYPES:
        raise HTTPException(422, f"unknown event type: {type!r}")
    q = db.query(UsageEvent).filter(UsageEvent.device_id == dev.id)
    if date:
        d = _parse_date_param(date)
        start = datetime.combine(d, time.min).timestamp()
        end = start + 86400
        q = q.filter(UsageEvent.ts_epoch >= start, UsageEvent.ts_epoch < end)
    if type:
        q = q.filter(UsageEvent.type == type)
    rows = q.order_by(UsageEvent.ts_epoch.desc(), UsageEvent.id.desc()).limit(2000).all()
    items = []
    skipped = 0
    for e in rows:
        if e.type in ("app_start", "app_stop") and is_system_process(e.subject):
            continue
        if e.type == "domain_query" and is_background_domain(e.subject):
            continue
        if skipped < offset:
            skipped += 1
            continue
        ts_dt = datetime.fromtimestamp(e.ts_epoch, tz=timezone.utc).replace(tzinfo=None)
        items.append({
            "id": e.id,
            "ts": _iso_utc(ts_dt),
            "ts_epoch": e.ts_epoch,
            "device_id": e.device_id,
            "child_id": e.child_id,
            "type": e.type,
            "subject": e.subject,
            "duration_sec": e.duration_sec,
            "policy_id": e.policy_id,
        })
        if len(items) >= limit:
            break
    return items


@app.get("/reports/{device_id}/week")
def report_week(device_id: int, end: str | None = Query(default=None),
                parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    dev = owned_device(db, parent, device_id)
    end_d = _parse_date_param(end)
    days = []
    for i in range(6, -1, -1):
        d = end_d - timedelta(days=i)
        rep = _daily_report(db, dev.id, d)
        days.append({"date": str(d), "total_app_minutes": rep["total_app_minutes"],
                     "screen_time_minutes": rep["screen_time_minutes"],
                     "blocks": rep["blocks"]})
    return {"device_id": dev.id, "days": days}


@app.get("/audit")
def list_audit(limit: int = Query(default=200, ge=1, le=500),
               offset: int = Query(default=0, ge=0),
               parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    q = db.query(AuditLog)
    if parent.role != "admin":
        q = q.filter(AuditLog.parent_id == parent.id)  # không lộ log của phụ huynh khác
    rows = q.order_by(AuditLog.id.desc()).offset(offset).limit(limit).all()
    return [{"id": a.id, "actor": a.actor, "role": a.role, "action": a.action, "ip": a.ip,
             "old": a.old, "new": a.new, "ts": _iso_utc(a.ts)}
            for a in rows]


@app.get("/domains")
def list_domains(q: str = "", category: str | None = None,
                 limit: int = Query(default=500, ge=1, le=500),
                 offset: int = Query(default=0, ge=0),
                 parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    query = db.query(DomainCategory)
    if category:
        query = query.filter_by(category=category)
    if q:
        query = query.filter(DomainCategory.domain.like(f"%{q.lower()}%"))
    rows = query.order_by(DomainCategory.domain).offset(offset).limit(limit).all()
    return [{"domain": r.domain, "category": r.category, "note": r.note} for r in rows]


@app.get("/admin/overview")
def admin_overview(parent: Parent = Depends(get_current_parent), db: Session = Depends(get_db)):
    if parent.role != "admin":
        raise HTTPException(403, "admin only")
    return {"parents": db.query(Parent).count(), "children": db.query(Child).count(),
            "devices": db.query(Device).count(), "events": db.query(UsageEvent).count()}


# ------------------------------------------------------------------ websocket
@app.websocket("/ws/device")
async def ws_device(ws: WebSocket, token: str = ""):
    tok = token or ""
    auth_hdr = ws.headers.get("authorization") or ""
    if not tok and auth_hdr.lower().startswith("bearer "):
        tok = auth_hdr[7:].strip()
    if not tok:
        await ws.close(code=4401)
        return
    db = SessionLocal()
    try:
        dev = db.query(Device).filter_by(access_token_hash=hash_token(tok),
                                         revoked=False).first()
        expired = bool(dev and dev.access_expires_at and dev.access_expires_at < utcnow())
    finally:
        db.close()
    if not dev or expired:
        await ws.close(code=4401)
        return
    did = dev.id
    await manager.connect(did, ws)
    db = SessionLocal()
    try:
        d = db.get(Device, did)
        if d:
            d.last_seen = utcnow()
            db.commit()
        while True:
            msg = await ws.receive_json()
            if msg.get("type") == "ping":
                await ws.send_json({"type": "pong"})
            elif msg.get("type") == "ack" and msg.get("command_id"):
                c = db.get(Command, int(msg["command_id"]))
                if c and c.device_id == did:
                    c.status = "done"
                    c.ack_at = utcnow()
                    db.commit()
    except WebSocketDisconnect:
        pass
    finally:
        db.close()
        manager.disconnect(did, ws)
