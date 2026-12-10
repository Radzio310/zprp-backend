"""Handball Bastion na komputerze - czyste reguły (bez sieci i bazy).

Trzy drogi parowania, jedna sesja urządzenia (30 dni, bez przedłużania):
  - QR: komputer pokazuje kod, aplikacja skanuje i zatwierdza (arkusz z nazwą urządzenia),
  - kod z aplikacji: 8 znaków, 5 min, jednorazowy, 10 prób na kod,
  - link z aplikacji: token, 10 min, jednorazowy, wykupywany tylko POST-em.
Sesja komputera otwiera WYŁĄCZNIE ścieżki z `SCOPE_PREFIX`.
"""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Mapping, Optional

from app import mentor_panel_rules as R

SCOPE_PREFIX = "/mentor-panel/bastion/"
PAIR_TTL = timedelta(minutes=3)
CODE_TTL = timedelta(minutes=5)
LINK_TTL = timedelta(minutes=10)
DEVICE_TTL = timedelta(days=30)
CODE_MAX_FAILS = 10
SITE = "https://www.bazapodreka.app"
APP_SCHEME = "refhandballapp://bastion/pair"
# Origin, z których wolno zapisywać ciasteczkiem urządzenia (obrona obok CSRF); brak Origin = nie przeglądarka/GET.
ORIGINS = (
    "https://www.bazapodreka.app", "https://bazapodreka.app", "https://baza-web-two.vercel.app",
    "http://localhost:8081", "http://127.0.0.1:8081",
)

ERRORS = {
    "RATE_LIMITED": 429, "PAIR_NOT_FOUND": 404, "PAIR_EXPIRED": 410, "PAIR_USED": 409, "PAIR_DENIED": 403,
    "CODE_INVALID": 400, "LINK_EXPIRED": 410, "LINK_USED": 409, "UNAUTHENTICATED": 401, "SESSION_EXPIRED": 401,
    "CSRF": 403, "SCOPE_BASTION_ONLY": 403, "DEVICE_NOT_FOUND": 404,
}


def s(value: Any) -> str:
    return R.s(value)


def hash_secret(value: str, purpose: str = "") -> str:
    return hashlib.sha256(f"{purpose}:{value}".encode("utf-8")).hexdigest()


def new_session_token() -> str:
    return secrets.token_urlsafe(48)


def new_link_token() -> str:
    return secrets.token_urlsafe(32)


def new_pair_code(rand=secrets.choice) -> str:
    return R.new_qr_code(rand)


def short_code(code: str) -> str:
    c = s(code)
    return f"{c[:4]}-{c[4:]}" if len(c) == R.QR_LENGTH else c


def normalize_code(value: Any) -> str:
    """„k7q4 m2xn" / „K7Q4-M2XN" -> „K7Q4M2XN"; zły kształt -> ""."""
    return R.normalize_qr_code(value)


def csrf_token(secret: str, session_hash: str, csrf_hash: str) -> str:
    message = f"bastion-csrf:{session_hash}:{csrf_hash}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def csrf_ok(sent: Optional[str], expected: str) -> bool:
    return bool(sent) and hmac.compare_digest(sent, expected)


def path_in_scope(path: str) -> bool:
    """Tylko /mentor-panel/bastion/*; odrzuca ukośniki podwójne i segmenty `..`/`.`."""
    p = path or ""
    if not p.startswith(SCOPE_PREFIX) or "//" in p or "\\" in p:
        return False
    return not any(seg in ("..", ".") or seg.lower() in ("%2e", "%2e%2e") for seg in p.split("/"))


def origin_ok(origin: Optional[str]) -> bool:
    return not origin or origin in ORIGINS


def pair_status(row: Optional[Mapping[str, Any]], now: datetime) -> str:
    """`waiting` | `approved` | `denied` | `expired` | `used`."""
    if not row:
        return "expired"
    if row.get("consumed_at"):
        return "used"
    if row.get("denied_at"):
        return "denied"
    if row.get("approved_by") and row.get("approved_at"):
        return "approved"
    expires = R.aware(row.get("expires_at"))
    return "expired" if not expires or expires <= now else "waiting"


def code_state(row: Optional[Mapping[str, Any]], now: datetime, kind: str) -> str:
    """`ok` | `missing` | `used` | `expired` | `locked` dla wiersza kodu albo linku."""
    if not row or s(row.get("kind")) != kind:
        return "missing"
    if row.get("used_at"):
        return "used"
    expires = R.aware(row.get("expires_at"))
    if not expires or expires <= now:
        return "expired"
    if int(row.get("fail_count") or 0) >= CODE_MAX_FAILS:
        return "locked"
    return "ok"


def device_active(row: Optional[Mapping[str, Any]], now: datetime) -> bool:
    if not row or row.get("revoked_at"):
        return False
    expires = R.aware(row.get("expires_at"))
    return bool(expires and expires > now)


def parse_user_agent(user_agent: Any) -> tuple[str, str]:
    """(przeglądarka, system) z „Chrome na Windows" (puste = nieznany)."""
    hint = R.device_hint(user_agent)
    if " na " in hint:
        browser, system = hint.split(" na ", 1)
        return browser, system
    return hint, ""


def clean_label(value: Any, user_agent: Any = "") -> str:
    """Nazwa urządzenia: tekst od klienta albo „Chrome na Windows"; bez znaków sterujących, do 60 znaków."""
    text = re.sub(r"[\x00-\x1f\x7f<>]", "", s(value))
    text = re.sub(r"\s+", " ", text).strip()[:60]
    return text or R.device_hint(user_agent)


def device_view(row: Mapping[str, Any]) -> dict:
    browser, system = parse_user_agent(row.get("user_agent"))
    return {
        "id": s(row.get("id")), "label": s(row.get("label")) or R.device_hint(row.get("user_agent")),
        "browser": browser, "os": system, "paired_via": s(row.get("paired_via")),
        "created_at": row.get("created_at"), "last_seen_at": row.get("last_seen_at"), "expires_at": row.get("expires_at"),
    }


def ip_hint(address: str) -> str:
    """Z adresu zostaje tylko początek (RODO): „83.12.x.x" / pierwszy człon IPv6."""
    a = s(address)
    if "." in a:
        parts = a.split(".")
        return ".".join(parts[:2] + ["x", "x"]) if len(parts) == 4 else ""
    if ":" in a:
        return a.split(":")[0] + ":x"
    return ""


def expired_cutoffs(now: datetime) -> dict:
    return {"pairings": now - timedelta(days=1), "codes": now - timedelta(days=1), "devices": now - timedelta(days=7)}
