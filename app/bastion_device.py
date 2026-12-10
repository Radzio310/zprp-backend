"""Handball Bastion na komputerze - parowanie i sesje urządzeń (prefiks `/mentor-panel/bastion/device`).

Trzy drogi (QR, kod z aplikacji, link z aplikacji) kończą się tak samo: wiersz `bastion_devices` i ciasteczko
`baza_bastion_session` (httpOnly, 30 dni). Reguły: `app/bastion_device_rules.py`; sprawdzanie sesji na trasach
Bastionu: `bastion_actor` w `app/mentor_panel_auth.py`. Błędy płaskie: `{error, code, message}` (`C.err`).
"""

from __future__ import annotations

import asyncio
import hmac
import secrets
import time
from typing import Any, Dict, Optional

from fastapi import APIRouter, Depends, Query, Request, Response
from pydantic import BaseModel, Field
from sqlalchemy import and_, select, update

from app import bastion_device_rules as BD
from app import mentor_panel_auth as A
from app import mentor_panel_core as C
from app import mentor_panel_rules as R
from app.db import bastion_app_codes, bastion_devices, bastion_pairings, database, mentor_bastion_connections
from app.pod_reka_login_rules import AttemptLimiter, client_key

router = APIRouter(prefix="/mentor-panel/bastion/device", tags=["Bastion komputer"])
POLL_MAX_S = 25
SITE = BD.SITE

_START_LIMITER = AttemptLimiter(limit=30)
_REDEEM_LIMITER = AttemptLimiter(limit=5)            # złe kody z jednego adresu
_REDEEM_GLOBAL = AttemptLimiter(limit=60)            # złe kody ze wszystkich adresów (zgadywanie rozproszone)
_LINK_LIMITER = AttemptLimiter(limit=10)
_GENERATE_LIMITER = AttemptLimiter(limit=10)         # kody i linki generowane przez jedną osobę
_events: Dict[str, asyncio.Event] = {}


def _hash(value: str, purpose: str) -> str:
    return BD.hash_secret(value, purpose)


def _address(request: Request) -> str:
    return client_key(request.headers.get("x-forwarded-for", ""), request.client.host if request.client else "")


async def _app_actor(request: Request) -> C.MentorActor:
    """Tylko aplikacja (JWT): kody, linki, zatwierdzanie i lista urządzeń nigdy nie idą sesją komputera."""
    if not (request.headers.get("authorization") or "").lower().startswith("bearer "):
        raise C.err(401, "UNAUTHENTICATED", "Zaloguj się w aplikacji BAZA.")
    return await A.base_actor(request)


def _error(code: str, message: str):
    return C.err(BD.ERRORS[code], code, message)


async def _connected(judge_id: str) -> bool:
    row = await C.one(select(mentor_bastion_connections).where(mentor_bastion_connections.c.connection_key == f"personal-{judge_id}"))
    return bool(row and row.get("status") == "ready")


async def _me(judge_id: str) -> Dict[str, Any]:
    actor = await C.load_actor(judge_id, via="bastion")
    return {"judge_id": actor.judge_id, "display_name": actor.display_name, "photo_url": actor.photo_url,
            "bastion_connected": await _connected(judge_id)}


async def _open_session(request: Request, response: Response, judge_id: str, via: str, label: str = "") -> Dict[str, Any]:
    """Nowe urządzenie + ciasteczko; zwraca `{me, csrf, device_id, expires_at}`."""
    raw = BD.new_session_token()
    stamp = C.now()
    ua = (request.headers.get("user-agent") or "")[:300]
    device = {
        "id": R.new_id(), "judge_id": str(judge_id), "session_hash": A._hash(raw), "csrf_hash": A._hash(secrets.token_urlsafe(32)),
        "label": BD.clean_label(label, ua), "user_agent": ua or None, "ip_hint": BD.ip_hint(_address(request)) or None,
        "paired_via": via, "created_at": stamp, "expires_at": stamp + BD.DEVICE_TTL, "last_seen_at": stamp, "revoked_at": None,
    }
    await database.execute(bastion_devices.insert().values(**device))
    A.set_device_cookie(request, response, raw, device["expires_at"])
    return {"me": await _me(judge_id), "csrf": A.device_csrf(device), "device_id": device["id"], "expires_at": device["expires_at"]}


async def _claim(table, *conditions, values: Dict[str, Any]) -> bool:
    """Atomowe „zużycie": UPDATE ... WHERE <warunki> RETURNING; True tylko dla jednego wywołania."""
    pk = list(table.primary_key.columns)[0]
    row = await database.fetch_one(update(table).where(and_(*conditions)).values(**values).returning(pk))
    return row is not None


# ─── Parowanie QR ───────────────────────────────────────────────────────────


class ClientBody(BaseModel):
    client_label: Optional[str] = Field(default=None, max_length=80)


@router.post("/pair/start")
async def pair_start(request: Request, body: Optional[ClientBody] = None):
    key = f"start:{_address(request)}"
    if _START_LIMITER.blocked(key):
        raise _error("RATE_LIMITED", "Za dużo kodów naraz. Spróbuj za kilka minut.")
    _START_LIMITER.fail(key)
    poll_token = secrets.token_urlsafe(24)
    stamp = C.now()
    ua = (request.headers.get("user-agent") or "")[:300]
    for _ in range(5):
        code = BD.new_pair_code()
        try:
            await database.execute(bastion_pairings.insert().values(
                code=code, poll_hash=_hash(poll_token, "poll"), user_agent=ua or None,
                label=BD.clean_label(body.client_label if body else "", ua), created_at=stamp, expires_at=stamp + BD.PAIR_TTL))
            break
        except Exception:  # noqa: BLE001 - kolizja kodu
            continue
    else:
        raise C.err(503, "PAIR_UNAVAILABLE", "Nie udało się utworzyć kodu. Spróbuj ponownie.")
    return {"code": code, "short_code": BD.short_code(code), "poll_token": poll_token, "expires_at": stamp + BD.PAIR_TTL,
            "qr_url": f"{SITE}/bastion/z/{code}", "app_url": f"{BD.APP_SCHEME}/{code}"}


async def _pairing(code: str) -> Optional[Dict[str, Any]]:
    return await C.one(select(bastion_pairings).where(bastion_pairings.c.code == code))


@router.get("/pair/{code}")
async def pair_poll(code: str, request: Request, response: Response, poll_token: str = Query("", max_length=200),
                    wait: int = Query(20, ge=0, le=POLL_MAX_S)):
    response.headers["Cache-Control"] = "no-store"
    code = BD.normalize_code(code)
    row = await _pairing(code) if code else None
    if not row or not poll_token or not hmac.compare_digest(_hash(poll_token, "poll"), R.s(row.get("poll_hash"))):
        raise _error("PAIR_NOT_FOUND", "Ten kod parowania nie istnieje albo wygasł.")
    deadline = time.monotonic() + wait
    status = BD.pair_status(row, C.now())
    while status == "waiting" and time.monotonic() < deadline:
        ev = _events.setdefault(code, asyncio.Event())
        try:
            await asyncio.wait_for(ev.wait(), timeout=min(2.0, max(0.05, deadline - time.monotonic())))
        except asyncio.TimeoutError:
            pass
        ev.clear()
        row = await _pairing(code)
        status = BD.pair_status(row, C.now())
    if status != "approved":
        if status != "waiting":
            _events.pop(code, None)
        return {"status": "expired" if status == "used" else status}
    won = await _claim(bastion_pairings, bastion_pairings.c.code == code, bastion_pairings.c.consumed_at.is_(None),
                       values={"consumed_at": C.now()})
    _events.pop(code, None)
    if not won:
        return {"status": "expired"}
    return {"status": "approved", **await _open_session(request, response, row["approved_by"], "qr", R.s(row.get("label")))}


def _pair_problem(row: Optional[Dict[str, Any]], status: str):
    if status == "waiting":
        return None
    if not row:
        return _error("PAIR_NOT_FOUND", "Ten kod parowania nie istnieje albo wygasł.")
    return {
        "expired": _error("PAIR_EXPIRED", "Kod wygasł. Odśwież stronę na komputerze."),
        "used": _error("PAIR_USED", "Ten kod został już użyty."),
        "approved": _error("PAIR_USED", "Ten kod został już użyty."),
        "denied": _error("PAIR_DENIED", "To parowanie zostało odrzucone."),
    }[status]


async def _waiting_pairing(code: str) -> Dict[str, Any]:
    norm = BD.normalize_code(code)
    row = await _pairing(norm) if norm else None
    problem = _pair_problem(row, BD.pair_status(row, C.now()) if row else "missing")
    if problem:
        raise problem
    return row  # type: ignore[return-value]


@router.get("/pair/{code}/preview")
async def pair_preview(code: str, actor: C.MentorActor = Depends(_app_actor)):
    row = await _waiting_pairing(code)
    return {"device_label": R.s(row.get("label")) or R.device_hint(row.get("user_agent")),
            "device_hint": R.device_hint(row.get("user_agent")), "created_at": row.get("created_at"), "expires_at": row.get("expires_at")}


@router.post("/pair/{code}/approve")
async def pair_approve(code: str, actor: C.MentorActor = Depends(_app_actor)):
    row = await _waiting_pairing(code)
    won = await _claim(bastion_pairings, bastion_pairings.c.code == row["code"], bastion_pairings.c.approved_by.is_(None),
                       bastion_pairings.c.denied_at.is_(None), bastion_pairings.c.consumed_at.is_(None),
                       values={"approved_by": actor.judge_id, "approved_at": C.now()})
    if not won:
        raise _error("PAIR_USED", "Ten kod został już użyty.")
    ev = _events.get(row["code"])
    if ev:
        ev.set()
    return {"ok": True, "device_hint": R.device_hint(row.get("user_agent"))}


@router.post("/pair/{code}/deny")
async def pair_deny(code: str, actor: C.MentorActor = Depends(_app_actor)):
    row = await _waiting_pairing(code)
    await _claim(bastion_pairings, bastion_pairings.c.code == row["code"], bastion_pairings.c.approved_by.is_(None),
                 bastion_pairings.c.denied_at.is_(None), values={"denied_at": C.now()})
    ev = _events.get(row["code"])
    if ev:
        ev.set()
    return {"ok": True, "device_hint": R.device_hint(row.get("user_agent"))}


# ─── Kod i link z aplikacji ─────────────────────────────────────────────────


async def _issue(actor: C.MentorActor, kind: str, ttl, secret_value: str) -> Any:
    key = f"gen:{actor.judge_id}"
    if _GENERATE_LIMITER.blocked(key):
        raise _error("RATE_LIMITED", "Za dużo kodów naraz. Spróbuj za kilka minut.")
    _GENERATE_LIMITER.fail(key)
    stamp = C.now()
    # Jeden aktywny kod/link danego rodzaju na osobę: poprzedni przestaje działać.
    await database.execute(update(bastion_app_codes).where(and_(
        bastion_app_codes.c.judge_id == actor.judge_id, bastion_app_codes.c.kind == kind,
        bastion_app_codes.c.used_at.is_(None))).values(used_at=stamp))
    await database.execute(bastion_app_codes.insert().values(
        id=R.new_id(), judge_id=actor.judge_id, code_hash=_hash(secret_value, kind), kind=kind, created_at=stamp,
        expires_at=stamp + ttl, used_at=None, fail_count=0))
    return stamp + ttl


@router.post("/pair/app-code")
async def pair_app_code(actor: C.MentorActor = Depends(_app_actor)):
    code = BD.new_pair_code()
    expires = await _issue(actor, "code", BD.CODE_TTL, code)
    return {"code": BD.short_code(code), "expires_at": expires}


@router.post("/pair/app-link")
async def pair_app_link(actor: C.MentorActor = Depends(_app_actor)):
    token = BD.new_link_token()
    expires = await _issue(actor, "link", BD.LINK_TTL, token)
    return {"url": f"{SITE}/bastion/p/{token}", "expires_at": expires}


class RedeemCodeBody(BaseModel):
    code: str = Field(min_length=1, max_length=40)
    client_label: Optional[str] = Field(default=None, max_length=80)


class RedeemLinkBody(BaseModel):
    token: str = Field(min_length=10, max_length=200)
    client_label: Optional[str] = Field(default=None, max_length=80)


async def _redeem(kind: str, secret_value: str, request: Request, response: Response, label: Optional[str]) -> Dict[str, Any]:
    row = await C.one(select(bastion_app_codes).where(bastion_app_codes.c.code_hash == _hash(secret_value, kind))) if secret_value else None
    state = BD.code_state(row, C.now(), kind)
    if state != "ok":
        return {"state": state}
    won = await _claim(bastion_app_codes, bastion_app_codes.c.id == row["id"], bastion_app_codes.c.used_at.is_(None),
                       bastion_app_codes.c.expires_at > C.now(), values={"used_at": C.now()})
    if not won:
        return {"state": "used"}
    return await _open_session(request, response, row["judge_id"], kind, label or "")


@router.post("/pair/redeem-code")
async def pair_redeem_code(body: RedeemCodeBody, request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    ip_key = f"redeem:{_address(request)}"
    if _REDEEM_LIMITER.blocked(ip_key) or _REDEEM_GLOBAL.blocked("all"):
        raise _error("RATE_LIMITED", "Za dużo prób. Spróbuj za kilka minut.")
    code = BD.normalize_code(body.code)
    out = await _redeem("code", code, request, response, body.client_label)
    if "state" in out:
        _REDEEM_LIMITER.fail(ip_key)
        _REDEEM_GLOBAL.fail("all")
        raise _error("CODE_INVALID", "Kod jest nieprawidłowy, wygasł albo został już użyty. Wygeneruj nowy w aplikacji.")
    return out


@router.post("/pair/redeem-link")
async def pair_redeem_link(body: RedeemLinkBody, request: Request, response: Response):
    """Tylko POST: samo wejście na adres (GET, podgląd w komunikatorze, skaner linków) niczego nie wykupuje."""
    response.headers["Cache-Control"] = "no-store"
    key = f"link:{_address(request)}"
    if _LINK_LIMITER.blocked(key):
        raise _error("RATE_LIMITED", "Za dużo prób. Spróbuj za kilka minut.")
    out = await _redeem("link", body.token.strip(), request, response, body.client_label)
    if "state" in out:
        _LINK_LIMITER.fail(key)
        if out["state"] == "used":
            raise _error("LINK_USED", "Ten link został już użyty. Wygeneruj nowy w aplikacji.")
        raise _error("LINK_EXPIRED", "Link wygasł albo jest nieprawidłowy. Wygeneruj nowy w aplikacji.")
    return out


# ─── Sesja urządzenia ───────────────────────────────────────────────────────


async def _current_device(request: Request) -> Dict[str, Any]:
    raw = request.cookies.get(A.BASTION_COOKIE)
    if not raw:
        raise _error("UNAUTHENTICATED", "Sparuj komputer z aplikacją BAZA.")
    device = await A.device_from_cookie(raw)
    if not device:
        raise _error("SESSION_EXPIRED", "Sesja komputera wygasła albo została wylogowana. Sparuj komputer ponownie.")
    return device


@router.get("/me")
async def device_me(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    device = await _current_device(request)
    return {"me": await _me(device["judge_id"]), "expires_at": device["expires_at"], "csrf": A.device_csrf(device),
            "device_id": device["id"]}


@router.get("/csrf")
async def device_csrf(request: Request, response: Response):
    response.headers["Cache-Control"] = "no-store"
    device = await _current_device(request)
    salt = A._hash(secrets.token_urlsafe(32))
    await database.execute(update(bastion_devices).where(bastion_devices.c.id == device["id"]).values(csrf_hash=salt))
    return {"csrf": A.device_csrf({**device, "csrf_hash": salt})}


@router.post("/logout")
async def device_logout(request: Request, response: Response):
    """Bez CSRF (jak wylogowanie Mentora): wylogowanie cudzej sesji nic atakującemu nie daje."""
    raw = request.cookies.get(A.BASTION_COOKIE)
    if raw:
        await database.execute(update(bastion_devices).where(bastion_devices.c.session_hash == A._hash(raw))
                               .where(bastion_devices.c.revoked_at.is_(None)).values(revoked_at=C.now()))
    A.clear_device_cookie(request, response)
    return {"ok": True}


# ─── Lista urządzeń (aplikacja) ─────────────────────────────────────────────


@router.get("/devices")
async def devices_list(response: Response, actor: C.MentorActor = Depends(_app_actor)):
    response.headers["Cache-Control"] = "no-store"
    rows = await C.rows(select(bastion_devices).where(and_(
        bastion_devices.c.judge_id == actor.judge_id, bastion_devices.c.revoked_at.is_(None),
        bastion_devices.c.expires_at > C.now())).order_by(bastion_devices.c.last_seen_at.desc()))
    return {"devices": [BD.device_view(r) for r in rows]}


@router.delete("/devices/{device_id}")
async def device_revoke(device_id: str, actor: C.MentorActor = Depends(_app_actor)):
    won = await _claim(bastion_devices, bastion_devices.c.id == device_id, bastion_devices.c.judge_id == actor.judge_id,
                       bastion_devices.c.revoked_at.is_(None), values={"revoked_at": C.now()})
    if not won:
        raise _error("DEVICE_NOT_FOUND", "Nie ma takiego urządzenia.")
    return {"ok": True}
