import logging
import os
import hashlib
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional, Sequence, TypedDict, Union

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel
from sqlalchemy import and_, delete, insert, or_, select, text, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.db import (
    admin_alert_notifications,
    beach_users,
    database,
    province_match_events,
    province_match_notifications,
    province_match_sync_runs,
    push_local_match_receipts,
    push_schedules,
    push_tokens,
)
from app.province_match_monitor import configured_provinces, normalize_province
from .models import (
    PushRegisterRequest,
    PushIdentityRequest,
    PushScheduleBulkRequest,
    PushClearRequest,
)
from .token_cleanup import invalidate_rejected_fcm_token

router = APIRouter(prefix="/push", tags=["push"])

logger = logging.getLogger("app.push")


from app.client_version import version_at_least


def _utc_now():
    return datetime.now(timezone.utc)


def _clean_judge_id(value: Optional[str]) -> Optional[str]:
    """Numer sędziego bez spacji z brzegów.

    Adresowanie pushy to porównanie tekstów: lista administratorów jest
    przycinana przy odczycie, więc numer zapisany tu ze spacją nigdy się z nią
    nie zrówna i taki administrator milczy bez śladu w logu.
    """
    return str(value or "").strip() or None


class PushDeliveryReport(TypedDict):
    requestedJudges: int
    eligibleJudges: int
    acceptedJudges: int
    acceptedDevices: int
    failedDevices: int
    mutedDevices: int
    noDeviceJudges: int
    status: str
    errorStage: str
    perJudge: Dict[str, str]


async def send_push_to_judges_report(
    judge_ids: List[str],
    title: str,
    body: str,
    data: Optional[Dict[str, Any]] = None,
    app_variant: Optional[str] = None,
    market_broadcast: bool = False,
    preference_key: Optional[Union[str, Sequence[str]]] = None,
    min_app_version: Optional[str] = None,
) -> PushDeliveryReport:
    """
    Wysyła push NATYCHMIAST na wszystkie urządzenia podanych sędziów.

    W odróżnieniu od push_schedules (który czeka na przebieg schedulera) to jest
    droga dla rzeczy, które muszą dojść od razu — np. odpowiedź admina na
    zgłoszenie. Urządzenia bez zapisanego judge_id (starsze wersje aplikacji)
    po prostu nie dostaną powiadomienia; w aplikacji zostaje im licznik
    nieprzeczytanych.

    Zwraca liczby osób i urządzeń. „Accepted” znaczy przyjęte przez FCM,
    NIE wyświetlone na ekranie telefonu. Nigdy nie rzuca.
    """
    ids = sorted({str(j).strip() for j in judge_ids if str(j or "").strip()})
    person_outcomes: Dict[str, str] = {judge_id: "no_device" for judge_id in ids}
    def report(*, eligible: int = 0, accepted_judges: int = 0,
               accepted_devices: int = 0, failed_devices: int = 0,
               muted_devices: int = 0, status: str = "no_recipients",
               error_stage: str = "") -> PushDeliveryReport:
        return {
            "requestedJudges": len(ids),
            "eligibleJudges": eligible,
            "acceptedJudges": accepted_judges,
            "acceptedDevices": accepted_devices,
            "failedDevices": failed_devices,
            "mutedDevices": muted_devices,
            "noDeviceJudges": 0 if status == "error" else max(0, len(ids) - eligible),
            "status": status,
            "errorStage": error_stage,
            "perJudge": person_outcomes,
        }
    if not ids:
        return report()
    try:
        newest = push_tokens.alias("newest_push_owner")
        owner = select(newest.c.installation_id).where(
            newest.c.token == push_tokens.c.token,
            newest.c.token_type == push_tokens.c.token_type,
        ).order_by(newest.c.updated_at.desc(), newest.c.installation_id.desc()).limit(1).scalar_subquery()
        query = select(
                push_tokens.c.installation_id,
                push_tokens.c.judge_id,
                push_tokens.c.token,
                push_tokens.c.token_type,
                push_tokens.c.notification_prefs,
                push_tokens.c.app_id,
                push_tokens.c.app_version,
            ).where(push_tokens.c.judge_id.in_(ids)).where(push_tokens.c.installation_id == owner)
        if app_variant:
            query = query.where(or_(
                push_tokens.c.app_variant == app_variant,
                push_tokens.c.app_variant.is_(None),
            ))
        rows = await database.fetch_all(query)
    except Exception:
        logger.warning("push: odczyt urządzeń nieudany", exc_info=True)
        person_outcomes.update({judge_id: "lookup_error" for judge_id in ids})
        return report(status="error", error_stage="device_lookup")

    from .fcm import send_fcm_message
    from .device_policy import dev_pushes_enabled, device_allowed
    allow_dev = await dev_pushes_enabled()
    if market_broadcast:
        from app.match_market_rules import market_pushes_allowed
    if preference_key:
        from .preferences import notification_types_allowed

    # Ile urządzeń odpowiedziało NA SĘDZIEGO, a nie łącznie. Suma nie odróżnia
    # „poszło na trzy telefony jednego admina" od „poszło do trzech adminów",
    # a to jest dokładnie ta różnica, o którą chodzi przy cichej wysyłce.
    delivered: Dict[str, int] = {j: 0 for j in ids}
    eligible: Dict[str, int] = {j: 0 for j in ids}
    sent = 0
    failed = 0
    muted = 0
    sent_tokens: set[str] = set()
    for row in rows:
        if not device_allowed(row, allow_dev):
            continue
        # Funkcja dostępna dopiero od wersji X: starsza aplikacja (albo bez
        # zapisanej wersji) nie umie otworzyć takiego powiadomienia.
        if min_app_version and not version_at_least(row["app_version"], min_app_version):
            continue
        judge_id = str(row["judge_id"] or "").strip()
        if row["token_type"] != "device_fcm" or not str(row["token"] or "").strip():
            continue
        # Przełącznik z ustawień telefonu: rozsyłka giełdy albo typ podany
        # przez wołającego (np. niedyspozycje partnera).
        muted_here = (
            (market_broadcast and not market_pushes_allowed(row["notification_prefs"]))
            or (preference_key and not notification_types_allowed(row["notification_prefs"], preference_key))
        )
        if muted_here:
            muted += 1
            if person_outcomes[judge_id] == "no_device":
                person_outcomes[judge_id] = "muted"
            continue
        eligible[judge_id] = eligible.get(judge_id, 0) + 1
        if person_outcomes[judge_id] != "accepted":
            person_outcomes[judge_id] = "failed"
        try:
            if row["token"] in sent_tokens:
                continue
            sent_tokens.add(row["token"])
            await send_fcm_message(row["token"], title, body, data={**(data or {}), "judgeId": judge_id})
            sent += 1
            delivered[judge_id] = delivered.get(judge_id, 0) + 1
            person_outcomes[judge_id] = "accepted"
        except Exception as exc:
            failed += 1
            logger.warning(
                "push: wysyłka do instalacji %s nieudana: %s",
                row["installation_id"],
                exc,
            )
            try:
                await invalidate_rejected_fcm_token(
                    row["installation_id"], row["token"], exc,
                )
            except Exception:  # noqa: BLE001
                logger.warning("push: czyszczenie tokenu nieudane", exc_info=True)
            # Wygasły token jednego urządzenia nie może zablokować reszty.
            continue

    # Rozsyłka honoruje przełącznik per urządzenie. Cisza użytkownika, który
    # wyłączył ją na telefonie, nie jest awarią dostarczania.
    honours_switch = market_broadcast or bool(preference_key)
    silent = [j for j, count in delivered.items() if not count and (not honours_switch or eligible.get(j, 0))]
    if silent:
        # Bez tego wpisu „mnie nie przyszło" jest nie do sprawdzenia po fakcie.
        logger.warning(
            "push: brak sprawnego urządzenia dla sędziów %s (tytuł: %s)",
            ",".join(sorted(silent)),
            title,
        )
    eligible_judges = sum(1 for count in eligible.values() if count)
    accepted_judges = sum(1 for count in delivered.values() if count)
    status = (
        "accepted" if accepted_judges == len(ids) and failed == 0 else
        "partial" if accepted_judges else
        "failed" if failed else
        "muted" if muted and not eligible_judges else
        "no_devices"
    )
    return report(
        eligible=eligible_judges, accepted_judges=accepted_judges,
        accepted_devices=sent, failed_devices=failed, muted_devices=muted,
        status=status,
    )


async def send_push_to_judges(
    judge_ids: List[str],
    title: str,
    body: str,
    data: Optional[Dict[str, Any]] = None,
    app_variant: Optional[str] = None,
    market_broadcast: bool = False,
    preference_key: Optional[Union[str, Sequence[str]]] = None,
) -> int:
    """Zachowuje dotychczasowy kontrakt pozostałych modułów: liczba urządzeń."""
    result = await send_push_to_judges_report(
        judge_ids, title, body, data,
        app_variant=app_variant, market_broadcast=market_broadcast,
        preference_key=preference_key,
    )
    return result["acceptedDevices"]

def _send_hour_utc(dt: datetime) -> int:
    return int(dt.timestamp() // 3600)

def _parse_utc_iso(s: str) -> datetime:
    try:
        # expects ISO like 2026-01-20T12:34:56Z or with +00:00
        if s.endswith("Z"):
            s = s[:-1] + "+00:00"
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid send_at_utc format")

@router.post("/register")
async def register(req: PushRegisterRequest):
    if req.paused:
        return await _pause(req)
    if not req.installation_id or not req.token:
        raise HTTPException(status_code=400, detail="Missing installation_id or token")

    # Reinstallation/Keychain restoration can give one iPhone several installation
    # IDs with the SAME FCM token. APNs collapse IDs do not prevent repeated alerts
    # that have already been delivered. One physical token must have one owner.
    key = int.from_bytes(hashlib.sha256(f"push:{req.token}".encode()).digest()[:8], "big", signed=True)
    async with database.transaction():
        await database.execute(text("SELECT pg_advisory_xact_lock(:key)").bindparams(key=key))
        result = await _register(req)
        await database.execute(update(push_tokens).where(
            push_tokens.c.token_type == req.token_type,
            push_tokens.c.token == req.token,
            push_tokens.c.installation_id != req.installation_id,
        ).values(token="", judge_id=None, province=None, updated_at=_utc_now()))
        return result


async def _pause(req: PushRegisterRequest):
    """BAZA OTA z wyłączonymi powiadomieniami: token instalacji znika z serwera, tożsamość zostaje.

    Kasowanie tokenu po stronie telefonu (Firebase `deleteToken`) nie wystarczało - stary token potrafił dalej
    przyjmować wysyłki i powiadomienia przychodziły podwójnie. Pusty token pomija każda wysyłka. Czyścimy też wiersze
    z tym samym tokenem (stare instalacje tej samej paczki na tym telefonie). Włączenie to zwykła rejestracja.
    """
    if not req.installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")
    match = push_tokens.c.installation_id == req.installation_id
    token = (req.token or "").strip()
    if token:
        match = or_(match, and_(push_tokens.c.token == token, push_tokens.c.token_type == req.token_type))
    await database.execute(update(push_tokens).where(match).values(token="", token_type="paused", updated_at=_utc_now()))
    return {"ok": True, "paused": True}


async def _register(req: PushRegisterRequest):

    now = _utc_now()

    # upsert by installation_id
    stmt = select(push_tokens.c.installation_id).where(
        push_tokens.c.installation_id == req.installation_id
    )
    existing = await database.fetch_one(stmt)

    if existing:
        identity_values: Dict[str, Any] = {}
        if req.identity_known:
            identity_values["judge_id"] = _clean_judge_id(req.judge_id)
            identity_values["province"] = normalize_province(req.province) or None
        elif req.judge_id:
            # Kompatybilność ze starszą wersją, która wysyła judge_id, ale nie
            # zna jeszcze identity_known.
            identity_values["judge_id"] = _clean_judge_id(req.judge_id)
        if req.province and not req.identity_known:
            identity_values["province"] = normalize_province(req.province) or None
        if req.notification_prefs:
            identity_values["notification_prefs"] = req.notification_prefs
        upd = (
            update(push_tokens)
            .where(push_tokens.c.installation_id == req.installation_id)
            .values(
                token_type=req.token_type,
                token=req.token,
                platform=req.platform,
                app_variant=req.app_variant,
                app_id=req.app_id,
                # Wersji nie kasujemy, gdy żądanie przyjdzie ze starej aplikacji.
                **({"app_version": req.app_version.strip()} if (req.app_version or "").strip() else {}),
                # Nie kasujemy zapisanego judge_id, gdy przyjdzie żądanie ze
                # starszej aplikacji, która tego pola nie zna.
                **identity_values,
                updated_at=now,
            )
        )
        await database.execute(upd)
    else:
        ins = insert(push_tokens).values(
            installation_id=req.installation_id,
            token_type=req.token_type,
            token=req.token,
            platform=req.platform,
            app_variant=req.app_variant,
            app_id=req.app_id,
            app_version=(req.app_version or "").strip() or None,
            judge_id=_clean_judge_id(req.judge_id),
            province=normalize_province(req.province) or None,
            notification_prefs=req.notification_prefs or {},
            updated_at=now,
        )
        await database.execute(ins)

    return {"ok": True}


@router.post("/identity")
async def update_push_identity(req: PushIdentityRequest):
    """Aktualizuje/usuwa tożsamość bez ponownego pobierania tokenu FCM."""
    if not req.installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")
    values: Dict[str, Any] = {
        "judge_id": _clean_judge_id(req.judge_id),
        "province": normalize_province(req.province) or None,
        "updated_at": _utc_now(),
    }
    if (req.app_version or "").strip():
        values["app_version"] = req.app_version.strip()
    if req.notification_prefs:
        values["notification_prefs"] = req.notification_prefs
    changed = await database.execute(
        update(push_tokens)
        .where(push_tokens.c.installation_id == req.installation_id)
        .values(**values)
    )
    return {"ok": True, "updated": bool(changed)}


class LocalMatchReceiptRequest(BaseModel):
    judge_id: str
    installation_id: str
    match_id: str
    observed_at: datetime


@router.post("/match-added/seen")
async def acknowledge_local_match_added(req: LocalMatchReceiptRequest):
    """Telefon już pokazał przydział; opóźniony monitor nie ma go powtarzać."""
    device = await database.fetch_one(select(push_tokens.c.judge_id).where(
        push_tokens.c.installation_id == req.installation_id))
    judge_id = _clean_judge_id(device["judge_id"]) if device else None
    if not judge_id or not req.match_id.isdigit():
        raise HTTPException(status_code=400, detail="Registered judge and numeric match_id required")
    if judge_id != _clean_judge_id(req.judge_id):
        raise HTTPException(status_code=409, detail="Push identity is not synchronized")
    now = _utc_now()
    observed_at = req.observed_at
    if observed_at.tzinfo is None:
        observed_at = observed_at.replace(tzinfo=timezone.utc)
    observed_at = min(observed_at, now)
    if observed_at < now - timedelta(days=7):
        return {"ok": True, "expired": True}
    await database.execute(pg_insert(push_local_match_receipts).values(
        installation_id=req.installation_id, judge_id=judge_id,
        match_id=req.match_id, observed_at=observed_at,
    ).on_conflict_do_update(
        index_elements=[push_local_match_receipts.c.installation_id,
            push_local_match_receipts.c.judge_id, push_local_match_receipts.c.match_id],
        # Starsza zaległa synchronizacja nie cofa nowszego potwierdzenia.
        set_={"observed_at": observed_at},
        where=push_local_match_receipts.c.observed_at < observed_at,
    ))
    return {"ok": True}


@router.get("/match-events")
async def list_match_events(installation_id: str, limit: int = 100):
    """Trwała skrzynka powiadomień o zmianach meczów dla jednej instalacji.

    Push i skrzynka są niezależne: jeśli system operacyjny nie pokaże pusha,
    aplikacja nadal pobierze wpis i scali go z lokalnym panelem powiadomień.
    """
    if not installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")
    from .device_policy import dev_pushes_enabled, device_allowed
    registered_device = await database.fetch_one(
        select(push_tokens.c.app_id, push_tokens.c.judge_id).where(
            push_tokens.c.installation_id == installation_id
        )
    )
    if not registered_device or not _clean_judge_id(registered_device["judge_id"]):
        return {"items": []}
    if not device_allowed(registered_device, await dev_pushes_enabled()):
        return {"items": []}
    limit = max(1, min(200, int(limit)))
    stmt = (
        select(
            province_match_notifications.c.id,
            province_match_notifications.c.event_id,
            province_match_notifications.c.title,
            province_match_notifications.c.body,
            province_match_notifications.c.data_json,
            province_match_notifications.c.status,
            province_match_notifications.c.last_error,
            province_match_notifications.c.created_at,
            province_match_notifications.c.sent_at,
            province_match_events.c.match_code,
            province_match_events.c.event_type,
        )
        .select_from(
            province_match_notifications.join(
                province_match_events,
                province_match_notifications.c.event_id == province_match_events.c.id,
            )
        )
        .where(province_match_notifications.c.installation_id == installation_id)
        .where(province_match_notifications.c.judge_id == _clean_judge_id(registered_device["judge_id"]))
        .where(province_match_notifications.c.send_at_utc <= _utc_now())
        .order_by(province_match_notifications.c.created_at.desc())
        .limit(limit)
    )
    rows = await database.fetch_all(stmt)
    return {"items": [dict(row) for row in rows]}


@router.get("/admin-alerts")
async def list_admin_alerts(installation_id: str, limit: int = 100):
    """Trwała skrzynka alertów admina przypisana do zalogowanej instalacji.

    Nie przyjmujemy ``judge_id`` z klienta. Tożsamość bierzemy z rekordu
    urządzenia, a następnie sprawdzamy ją względem tej samej listy adminów,
    której używa wysyłka push.
    """
    if not installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")

    device = await database.fetch_one(
        select(push_tokens.c.judge_id, push_tokens.c.app_id).where(
            push_tokens.c.installation_id == installation_id
        )
    )
    from .device_policy import dev_pushes_enabled, device_allowed
    if device and not device_allowed(device, await dev_pushes_enabled()):
        return {"items": []}
    judge_id = _clean_judge_id(device["judge_id"] if device else None)
    if not judge_id:
        return {"items": []}

    from app.admin_alerts import admin_judge_ids

    if judge_id not in await admin_judge_ids():
        return {"items": []}

    limit = max(1, min(200, int(limit)))
    rows = await database.fetch_all(
        select(admin_alert_notifications)
        .where(admin_alert_notifications.c.judge_id == judge_id)
        .order_by(admin_alert_notifications.c.created_at.desc())
        .limit(limit)
    )
    items = [dict(row) for row in rows]
    # Podejrzana zmiana w meczu testowym albo wpisanym ręcznie („GG") nie
    # obchodzi administratora (decyzja 24.10.2026) - także wpisy sprzed reguły.
    alarmy = {i.get("reference") for i in items if i.get("kind") == "proel_suspicious"}
    if alarmy:
        from app.proel_alarm_scan import oficjalne_klucze

        oficjalne = await oficjalne_klucze(alarmy)
        items = [i for i in items
                 if i.get("kind") != "proel_suspicious" or str(i.get("reference") or "").strip() in oficjalne]
    return {"items": items}


@router.get("/match-monitor/status")
async def match_monitor_status(request: Request, limit: int = 50):
    """Ostatnie przebiegi i ich rzeczywisty koszt (mecze/detail/eventy)."""
    admin_key = os.getenv("PUSH_ADMIN_KEY", "")
    if admin_key and request.headers.get("X-Admin-Key", "") != admin_key:
        raise HTTPException(status_code=401, detail="Unauthorized")
    rows = await database.fetch_all(
        select(province_match_sync_runs)
        .order_by(province_match_sync_runs.c.started_at.desc())
        .limit(max(1, min(200, int(limit))))
    )
    return {
        "enabled": os.getenv("ZPRP_MATCH_MONITOR_ENABLED", "true").lower()
        in ("1", "true", "yes", "on"),
        "configured_provinces": sorted(configured_provinces().keys()),
        "runs": [dict(row) for row in rows],
    }

@router.post("/schedules/clear")
async def clear(req: PushClearRequest):
    if not req.installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")

    stmt = delete(push_schedules).where(
        (push_schedules.c.installation_id == req.installation_id)
        & (push_schedules.c.status == "pending")
    )
    await database.execute(stmt)
    return {"ok": True}

@router.post("/schedule/bulk")
async def bulk(req: PushScheduleBulkRequest):
    if not req.installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")

    now = _utc_now()
    items = req.items or []
    device = await database.fetch_one(select(push_tokens.c.judge_id).where(
        push_tokens.c.installation_id == req.installation_id))
    intended_judge = _clean_judge_id(device["judge_id"]) if device else None

    inserted = 0

    for it in items:
        dt = _parse_utc_iso(it.send_at_utc)
        hour = _send_hour_utc(dt)
        data = {**(it.data or {})}
        if intended_judge:
            data["judgeId"] = intended_judge
        client_id = str(data.get("client_id") or "").strip()
        match_id = str(
            data.get("matchId")
            or data.get("match_id")
            or data.get("matchNumber")
            or ""
        ).strip()
        kind = str(data.get("type") or data.get("kind") or "scheduled").strip()
        logical = client_id or f"{kind}|{match_id}|{dt.isoformat()}"
        dedupe_key = hashlib.sha256(
            f"{req.installation_id}|{logical}".encode("utf-8")
        ).hexdigest()

        ins = pg_insert(push_schedules).values(
            installation_id=req.installation_id,
            send_at_utc=dt,
            send_hour_utc=hour,
            dedupe_key=dedupe_key,
            title=it.title,
            body=it.body,
            data_json=data,
            status="pending",
            attempts=0,
            last_error=None,
            created_at=now,
            updated_at=now,
        ).on_conflict_do_update(
            index_elements=[push_schedules.c.dedupe_key],
            index_where=push_schedules.c.dedupe_key.is_not(None),
            set_={
                "send_at_utc": dt,
                "send_hour_utc": hour,
                "title": it.title,
                "body": it.body,
                "data_json": data,
                "status": "pending",
                "attempts": 0,
                "last_error": None,
                "updated_at": now,
            },
            # Scheduler najpierw atomowo przejmuje rekord jako `processing`.
            # Równoległa synchronizacja tego samego przypomnienia nie może go
            # cofnąć do `pending`, bo drugi worker wysłałby tę samą wiadomość.
            where=and_(push_schedules.c.status != "processing",
                or_(push_schedules.c.status != "sent", push_schedules.c.send_at_utc != dt)),
        )
        await database.execute(ins)
        inserted += 1

    return {"ok": True, "inserted": inserted}

@router.get("/schedules")
async def list_schedules(
    installation_id: str,
    status: Optional[str] = None,
    limit: int = 200,
):
    if not installation_id:
        raise HTTPException(status_code=400, detail="Missing installation_id")
    limit = max(1, min(500, int(limit)))

    stmt = select(
        push_schedules.c.id,
        push_schedules.c.installation_id,
        push_schedules.c.send_at_utc,
        push_schedules.c.title,
        push_schedules.c.body,
        push_schedules.c.data_json,
        push_schedules.c.status,
        push_schedules.c.attempts,
        push_schedules.c.last_error,
        push_schedules.c.created_at,
    ).where(push_schedules.c.installation_id == installation_id)

    if status:
        stmt = stmt.where(push_schedules.c.status == status)

    stmt = stmt.order_by(push_schedules.c.send_at_utc.asc()).limit(limit)
    rows = await database.fetch_all(stmt)

    return {"items": [dict(r) for r in rows]}

@router.get("/schedules/all")
async def list_all(request: Request, limit: int = 200):
    admin_key = os.getenv("PUSH_ADMIN_KEY", "")
    if admin_key:
        got = request.headers.get("X-Admin-Key", "")
        if got != admin_key:
            raise HTTPException(status_code=401, detail="Unauthorized")

    limit = max(1, min(500, int(limit)))
    stmt = select(
        push_schedules.c.id,
        push_schedules.c.installation_id,
        push_schedules.c.send_at_utc,
        push_schedules.c.title,
        push_schedules.c.status,
        push_schedules.c.attempts,
        push_schedules.c.last_error,
        push_schedules.c.created_at,
    ).order_by(push_schedules.c.created_at.desc()).limit(limit)

    rows = await database.fetch_all(stmt)
    return {"items": [dict(r) for r in rows]}


# ─────────────────── Beach: send push to all devices of a user ───────────────

class NotifyUserRequest(BaseModel):
    user_id: int
    title: str
    body: str
    send_at_utc: str  # ISO UTC, e.g. "2026-05-01T10:00:00Z"
    data: Optional[Dict[str, Any]] = None


@router.post("/beach/notify-user")
async def beach_notify_user(req: NotifyUserRequest, request: Request):
    """
    Planuje powiadomienie push do WSZYSTKICH urządzeń (installation_ids) użytkownika Beach.
    Wymaga nagłówka X-Admin-Key.
    """
    admin_key = os.getenv("PUSH_ADMIN_KEY", "")
    if admin_key:
        got = request.headers.get("X-Admin-Key", "")
        if got != admin_key:
            raise HTTPException(status_code=401, detail="Unauthorized")

    send_at = _parse_utc_iso(req.send_at_utc)

    # Pobierz device_ids użytkownika
    row = await database.fetch_one(
        select(beach_users.c.device_ids).where(beach_users.c.id == req.user_id)
    )
    if not row:
        raise HTTPException(status_code=404, detail="User not found")

    device_ids: List[str] = list(row["device_ids"] or [])
    if not device_ids:
        return {"ok": True, "scheduled": 0, "skipped": 0, "reason": "no_devices"}

    now = _utc_now()
    send_hour = _send_hour_utc(send_at)
    scheduled = 0
    skipped = 0

    for installation_id in device_ids:
        # Deduplikacja: jeden push na (installation_id, send_hour_utc)
        existing = await database.fetch_one(
            select(push_schedules.c.id).where(
                (push_schedules.c.installation_id == installation_id)
                & (push_schedules.c.send_hour_utc == send_hour)
                & (push_schedules.c.status == "pending")
            )
        )
        if existing:
            skipped += 1
            continue

        await database.execute(
            insert(push_schedules).values(
                installation_id=installation_id,
                send_at_utc=send_at,
                send_hour_utc=send_hour,
                title=req.title,
                body=req.body,
                data_json=req.data or {},
                status="pending",
                attempts=0,
                last_error=None,
                created_at=now,
                updated_at=now,
            )
        )
        scheduled += 1

    return {"ok": True, "scheduled": scheduled, "skipped": skipped}
