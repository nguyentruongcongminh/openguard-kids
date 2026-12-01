import base64
import os
import sys
import tempfile

_ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(_ROOT, "server"))
sys.path.insert(0, _ROOT)

os.environ.setdefault("OGK_DB_PATH", os.path.join(tempfile.mkdtemp(), "ogk-test.db"))
os.environ.setdefault("OGK_MASTER_KEY", base64.b64encode(b"T" * 32).decode())
# Trên Windows, biến ProgramData luôn có sẵn (C:\ProgramData) nên setdefault
# không có tác dụng — phải ghi đè để pytest không bao giờ đụng tới dữ liệu
# thật tại C:\ProgramData\OpenGuardKids.
os.environ["ProgramData"] = tempfile.mkdtemp()

from app.models import Base, SessionLocal, engine, ensure_schema_migrations  # noqa: E402

Base.metadata.create_all(bind=engine)
ensure_schema_migrations(engine)

from app.policy import seed_domain_categories  # noqa: E402

_db = SessionLocal()
try:
    seed_domain_categories(_db)
finally:
    _db.close()
