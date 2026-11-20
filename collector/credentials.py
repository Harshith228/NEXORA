"""Per-collector SaaS credential storage (issued at enrollment; never logged).

POSIX: file mode 0600. Windows: inheritance removed and only the current user granted full control (icacls).
Re-enrollment overwrites (rotates) the credential; the SaaS invalidates the previous one.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def restrict_to_current_user(path: Path) -> bool:
    """Best effort: owner-only access. Returns True when the restriction was applied."""
    if os.name == "posix":
        os.chmod(path, 0o600)
        return (path.stat().st_mode & 0o077) == 0
    if sys.platform.startswith("win"):
        user = os.environ.get("USERNAME")
        domain = os.environ.get("USERDOMAIN")
        if not user:
            return False
        principal = f"{domain}\\{user}" if domain else user
        result = subprocess.run(["icacls", str(path), "/inheritance:r", "/grant:r", f"{principal}:F"],
                                capture_output=True, text=True, check=False)
        return result.returncode == 0
    return False


def save_credential(path: str | Path, *, tenant_id: str, collector_id: str, token: str, saas_url: str) -> dict[str, Any]:
    """Write the credential atomically with owner-only permissions. Returns metadata without the token."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_suffix(".tmp")
    record = {"tenant_id": tenant_id, "collector_id": collector_id, "collector_token": token, "saas_url": saas_url,
              "issued_at": datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")}
    if tmp.exists():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        json.dump(record, handle)
    restricted = restrict_to_current_user(tmp)
    os.replace(tmp, target)
    if os.name == "posix":
        os.chmod(target, 0o600)
    return {k: v for k, v in record.items() if k != "collector_token"} | {"restricted": restricted}


def load_credential(path: str | Path) -> dict[str, Any] | None:
    target = Path(path)
    if not target.exists():
        return None
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    return data if isinstance(data, dict) and data.get("collector_token") else None


def describe(path: str | Path) -> dict[str, Any]:
    """Credential metadata for status pages — never the token itself."""
    data = load_credential(path)
    if data is None:
        return {"enrolled": False}
    return {"enrolled": True, "tenant_id": data.get("tenant_id"), "collector_id": data.get("collector_id"),
            "issued_at": data.get("issued_at"), "saas_url": data.get("saas_url")}
