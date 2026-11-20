"""Create (or reset) a platform operator account — the production bootstrap path when demo mode is off.

    python scripts/create_operator.py --email ops@example.test     # create the first operator / rotate its password
    python scripts/create_operator.py <username>                   # legacy: by username
Prompts for the password (not echoed). Creates the account only when no platform operator exists; for an existing
operator it ROTATES the password and revokes all of that operator's sessions. It never creates a second operator.

Runs migrations first, enforces the password policy and audits the action. Run it on the SaaS host only.
"""
from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from sqlalchemy import select  # noqa: E402

from saas_backend.config import Settings  # noqa: E402
from saas_backend.database.db import make_engine, make_session_factory, utcnow  # noqa: E402
from saas_backend.database.migrate import run_migrations  # noqa: E402
from saas_backend.models.models import AuditLog, User  # noqa: E402
from saas_backend.security.auth import hash_password  # noqa: E402
from saas_backend.security.rbac import PLATFORM_OPERATOR  # noqa: E402
from saas_backend.security.sessions import password_problems, revoke_user_sessions  # noqa: E402
from shared.envfile import load_env_file  # noqa: E402


def main() -> int:
    import argparse
    ap = argparse.ArgumentParser(description="Create or rotate the NEXORA platform operator")
    ap.add_argument("username", nargs="?")
    ap.add_argument("--email")
    a = ap.parse_args()
    if not (a.username or a.email):
        print(__doc__)
        return 2
    from saas_backend.services.onboarding import normalize_email
    email = normalize_email(a.email) if a.email else None
    if a.email and email is None:
        print("invalid email address")
        return 2
    username = (a.username or "").lower()
    load_env_file(ROOT / "config" / "saas.env")
    settings = Settings.from_env()
    engine = make_engine(settings.db_path)
    run_migrations(engine)
    pw = getpass.getpass(f"Password for {username or email}: ")
    if pw != getpass.getpass("Repeat password: "):
        print("passwords do not match")
        return 1
    problems = password_problems(pw, username)
    if problems:
        print("password policy:", "; ".join(problems))
        return 1
    with make_session_factory(engine)() as db:
        user = None
        if email:
            user = db.scalar(select(User).where(User.email == email))
        if user is None and username:
            user = db.scalar(select(User).where(User.username == username))
        if user is not None and user.role != PLATFORM_OPERATOR:
            print("that account exists with a tenant role; refusing to convert it")
            return 1
        if user is None and db.scalar(select(User.id).where(User.role == PLATFORM_OPERATOR)) is not None:
            print("a platform operator already exists; refusing to create a second one (rotate its password instead)")
            return 1
        if user is None and not username:
            from saas_backend.services.seed import _derive_username
            username = _derive_username(db, email)
        username = user.username if user is not None else username
        if user is None:
            user = User(username=username, display_name="Platform Operator", role=PLATFORM_OPERATOR, tenant_id=None,
                        email=email, password_hash=hash_password(pw), is_active=True, created_at=utcnow(),
                        password_changed_at=utcnow())
            db.add(user)
            action = "operator_created_cli"
        else:
            user.password_hash, user.is_active, user.password_changed_at = hash_password(pw), True, utcnow()
            revoke_user_sessions(db, user, "password_reset_cli")
            action = "operator_password_reset_cli"
        db.add(AuditLog(actor="cli", tenant_id=None, action=action, target=username, detail=json.dumps({})))
        db.commit()
    print(f"{action}: {username}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
