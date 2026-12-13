# app/scorekeeper_links.py
#
# Podpisane, krótko ważne linki do PDF przebiegu Scorekeepera. Systemowe
# pobieranie na telefonie (folder Pobrane) nie niesie nagłówków właściciela,
# więc właściciel dostaje link z podpisem HMAC na SECRET_KEY.

from __future__ import annotations

import hashlib
import hmac
import os
import time

LINK_TTL_S = 300


def _secret() -> str:
    secret = os.getenv("SECRET_KEY")
    if secret:
        return secret
    from app.deps import get_settings

    return get_settings().SECRET_KEY


def link_sig(run_id: str, exp: int) -> str:
    key = hashlib.sha256(f"scorekeeper-pdf:{_secret()}".encode()).digest()
    return hmac.new(key, f"{run_id}:{exp}".encode(), hashlib.sha256).hexdigest()[:32]


def link_ok(run_id: str, exp: int, t: str) -> bool:
    return exp >= int(time.time()) and hmac.compare_digest(link_sig(run_id, exp), t or "")


def link_query(run_id: str) -> str:
    exp = int(time.time()) + LINK_TTL_S
    return f"t={link_sig(run_id, exp)}&exp={exp}"
