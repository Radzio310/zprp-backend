"""
Certyfikaty kursu sędziowskiego: projekty, szablony, linki i malowanie tła (29.12.2026).

DWIE DROGI WEJŚCIA, JEDNE PRAWA
  - aplikacja: JWT; Teach Master okręgu albo administrator (jak lista Młodych),
  - edytor (`/certyfikat#<token>`): nagłówek `X-Cert-Link`. Ten sam edytor otwiera się
    w aplikacji (link „app", 12 h) i na komputerze (link „share", 7 dni, do unieważnienia).
Token stoi w adresie po `#`, więc nie trafia do logów serwera ani do podglądów linków.
Link jest OKRĘGOWY: widzi projekty, szablony i nazwiska osób na kursie w tym okręgu.

  GET  /certyfikat                         strona edytora
  GET  /certyfikat/a/<plik>                skrypty, kroje i tła edytora
  GET  /certyfikat/herb/<okręg>.png        herb okręgu
  GET  /course-cert/boot                   wszystko na start (okręg, barwy, osoby, projekty)
  GET|POST /course-cert/projects           lista / nowy (pusty, z kopii, z szablonu)
  GET|PUT|DELETE /course-cert/projects/{id}
  POST /course-cert/projects/{id}/restore
  POST /course-cert/assets?kind=           wgranie obrazu (surowe bajty w treści)
  DELETE /course-cert/assets/{id}
  POST /course-cert/paint, GET /course-cert/jobs/{id}
  POST /course-cert/speech                 dyktowanie (surowe nagranie w treści, Whisper w Groq)
  POST /course-cert/improve                propozycje rozstawienia elementów (Claude)
  GET|POST /course-cert/links, DELETE /course-cert/links/{id}
"""
from __future__ import annotations

import asyncio
import hashlib
import io
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request
from fastapi.responses import FileResponse, HTMLResponse, Response
from pydantic import BaseModel
from sqlalchemy import and_, func, insert, select, update

from app import course_cert_rules as R
from app.db import (
    course_cert_assets as A,
    course_cert_jobs as J,
    course_cert_links as L,
    course_cert_projects as P,
    database,
    young_referees,
)
from app.deps import get_optional_jwt_payload
from app.exam_print_theme import PROVINCE_COLORS, province_slug
from app.pod_reka_login_rules import AttemptLimiter, client_key
from app.province_access import MASTER_TEACH
from app.province_guard import actor_judge_id, ensure_province_write
from app.settlement_province import canonical, display, spellings
from app.young_stage import COURSE

logger = logging.getLogger("app.course_cert")

router = APIRouter(tags=["Certyfikaty kursu"])

PAGE_DIR = Path(__file__).resolve().parent / "course_cert_page"
CREST_DIR = PAGE_DIR / "okregi"
_BAD_LINK = AttemptLimiter(limit=40)
_tasks: set = set()


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _assets_dir() -> Path:
    root = os.getenv("RAILWAY_VOLUME_MOUNT_PATH")
    base = Path(root) / "static" if root else Path(__file__).resolve().parents[1] / "static"
    path = base / "course-cert"
    path.mkdir(parents=True, exist_ok=True)
    return path


# ── kto pyta ────────────────────────────────────────────────────────────────


class Actor(BaseModel):
    province: str
    who: str
    via: str  # jwt | link
    project_id: Optional[str] = None


async def _actor(
    request: Request,
    province: str = Query(""),
    x_cert_link: str = Header(""),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
) -> Actor:
    if x_cert_link:
        peer = client_key(request.headers.get("x-forwarded-for", ""), request.client.host if request.client else "")
        if _BAD_LINK.blocked(peer):
            raise HTTPException(429, "Za dużo prób. Poczekaj chwilę.")
        row = await database.fetch_one(select(L).where(L.c.token_hash == R.token_hash(x_cert_link)))
        if row is None or not R.link_alive(row):
            if row is None:
                _BAD_LINK.fail(peer)
            raise HTTPException(401, "Ten link wygasł albo został unieważniony. Poproś o nowy z aplikacji BAZA.")
        used = row["last_used_at"]
        if used is None or _now() - (used if used.tzinfo else used.replace(tzinfo=timezone.utc)) > timedelta(minutes=5):
            await database.execute(update(L).where(L.c.id == row["id"]).values(last_used_at=_now()))
        return Actor(province=row["province"], who=row["created_by"], via="link", project_id=row["project_id"])
    if payload is None:
        raise HTTPException(401, "Zaloguj się w aplikacji BAZA.")
    key = canonical(province)
    if not key:
        raise HTTPException(400, "Podaj okręg.")
    # Token jest, więc okres przejściowy `province_guard` tu nie działa: bez prawa jest 403.
    await ensure_province_write(payload, province=display(key) or key, kind=MASTER_TEACH, action="Certyfikaty kursu")
    return Actor(province=key, who=actor_judge_id(payload), via="jwt")


def _only_app(actor: Actor) -> None:
    if actor.via != "jwt":
        raise HTTPException(403, "Linki wydaje i unieważnia aplikacja BAZA.")


def _bad(exc: R.Invalid) -> HTTPException:
    return HTTPException(400, str(exc))


# ── projekty ────────────────────────────────────────────────────────────────


def _iso(value: Any) -> Optional[str]:
    return value.isoformat() if isinstance(value, datetime) else None


def _light(row: Any) -> Dict[str, Any]:
    return {
        "id": row["id"], "kind": row["kind"], "name": row["name"], "season": row["season"],
        "thumb": row["thumb"], "rev": row["rev"], "updated_at": _iso(row["updated_at"]),
    }


def _full(row: Any) -> Dict[str, Any]:
    import json

    return {**_light(row), "scene": json.loads(row["scene"])}


async def _project(actor: Actor, project_id: str, deleted: bool = False) -> Any:
    row = await database.fetch_one(select(P).where(and_(P.c.id == project_id, P.c.province == actor.province)))
    if row is None or (row["deleted_at"] is not None and not deleted):
        raise HTTPException(404, "Nie ma takiego projektu. Mógł zostać usunięty.")
    return row


async def _projects(province: str) -> List[Dict[str, Any]]:
    cols = [c for c in P.c if c.name != "scene"]
    rows = await database.fetch_all(
        select(*cols).where(and_(P.c.province == province, P.c.deleted_at.is_(None))).order_by(P.c.updated_at.desc()).limit(200)
    )
    return [_light(r) for r in rows]


class NewProject(BaseModel):
    name: Optional[str] = None
    kind: str = "project"
    season: Optional[str] = None
    scene: Optional[Dict[str, Any]] = None
    #: Kopia istniejącego projektu albo szablonu.
    copy_of: Optional[str] = None
    thumb: Optional[str] = None


class SaveProject(BaseModel):
    rev: int
    name: Optional[str] = None
    season: Optional[str] = None
    scene: Optional[Dict[str, Any]] = None
    thumb: Optional[str] = None


@router.get("/course-cert/projects", summary="Projekty i szablony certyfikatów okręgu")
async def list_projects(actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    return {"projects": await _projects(actor.province)}


@router.post("/course-cert/projects", summary="Nowy projekt albo szablon")
async def create_project(body: NewProject, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    kind = body.kind if body.kind in R.KINDS else "project"
    source = await _project(actor, body.copy_of) if body.copy_of else None
    try:
        scene = source["scene"] if source is not None else R.clean_scene(body.scene)
    except R.Invalid as exc:
        raise _bad(exc)
    now = _now()
    row = {
        "id": str(uuid.uuid4()), "province": actor.province, "kind": kind,
        "name": R.clean_name(body.name, f"{source['name']} (kopia)" if source is not None else "Certyfikat"),
        "season": R.clean_season(body.season) or (source["season"] if source is not None else None),
        "scene": scene, "thumb": source["thumb"] if source is not None else R.clean_thumb(body.thumb),
        "rev": 1, "created_by": actor.who, "created_at": now, "updated_at": now,
    }
    await database.execute(insert(P).values(**row))
    return _full(row)


@router.get("/course-cert/projects/{project_id}", summary="Projekt ze sceną")
async def get_project(project_id: str, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    return _full(await _project(actor, project_id))


@router.put("/course-cert/projects/{project_id}", summary="Zapis projektu (rev pilnuje zmian z drugiego urządzenia)")
async def save_project(project_id: str, body: SaveProject, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    await _project(actor, project_id)
    values: Dict[str, Any] = {"updated_at": _now(), "rev": P.c.rev + 1}
    try:
        if body.scene is not None:
            values["scene"] = R.clean_scene(body.scene)
    except R.Invalid as exc:
        raise _bad(exc)
    if body.name is not None:
        values["name"] = R.clean_name(body.name)
    if body.season is not None:
        values["season"] = R.clean_season(body.season)
    if R.clean_thumb(body.thumb):
        values["thumb"] = R.clean_thumb(body.thumb)
    # Warunek na `rev` w samym UPDATE: dwa zapisy naraz nie nadpiszą się po cichu.
    row = await database.fetch_one(
        update(P).where(and_(P.c.id == project_id, P.c.rev == body.rev)).values(**values).returning(P.c.rev, P.c.updated_at)
    )
    if row is None:
        raise HTTPException(409, "Ten projekt zmienił się na innym urządzeniu.")
    return {"rev": row["rev"], "updated_at": _iso(row["updated_at"])}


@router.delete("/course-cert/projects/{project_id}", summary="Usuń projekt (do przywrócenia)")
async def delete_project(project_id: str, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    await _project(actor, project_id)
    await database.execute(update(P).where(P.c.id == project_id).values(deleted_at=_now()))
    return {"success": True}


@router.post("/course-cert/projects/{project_id}/restore", summary="Przywróć usunięty projekt")
async def restore_project(project_id: str, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    await _project(actor, project_id, deleted=True)
    await database.execute(update(P).where(P.c.id == project_id).values(deleted_at=None))
    return {"success": True}


# ── start edytora ───────────────────────────────────────────────────────────


async def _people(province: str) -> List[Dict[str, Any]]:
    rows = await database.fetch_all(
        select(young_referees)
        .where(young_referees.c.province.in_(spellings(province) or [province]))
        .where(young_referees.c.is_active.is_(True))
        .order_by(young_referees.c.full_name.asc())
    )
    out = []
    for row in rows:
        first, last = R.split_name(row["full_name"])
        out.append({"id": str(row["id"]), "first": first, "last": last, "stage": row["stage"], "course": row["stage"] == COURSE})
    return out


async def _assets(province: str) -> List[Dict[str, Any]]:
    rows = await database.fetch_all(
        select(A).where(and_(A.c.province == province, A.c.deleted_at.is_(None))).order_by(A.c.created_at.desc()).limit(120)
    )
    return [_asset(r) for r in rows]


def _asset(row: Any) -> Dict[str, Any]:
    return {k: row[k] for k in ("id", "kind", "source", "url", "thumb_url", "width", "height", "prompt")}


def _daily_limit() -> int:
    try:
        return max(0, int(os.getenv("COURSE_CERT_AI_DAILY", R.AI_DAILY)))
    except ValueError:
        return R.AI_DAILY


async def _paint_used(province: str) -> int:
    return int(await database.fetch_val(
        select(func.count()).select_from(J).where(
            and_(J.c.province == province, J.c.counts.is_(True), J.c.created_at > _now() - timedelta(hours=24)))
    ) or 0)


@router.get("/course-cert/boot", summary="Dane startowe edytora")
async def boot(actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    slug = province_slug(actor.province)
    colors = PROVINCE_COLORS.get(slug, ("#A8823A", "#2B2118"))
    running, projects, people, assets, used = await asyncio.gather(
        database.fetch_all(
            select(J).where(and_(J.c.province == actor.province, J.c.status == "painting")).order_by(J.c.created_at.desc())),
        _projects(actor.province), _people(actor.province), _assets(actor.province), _paint_used(actor.province))
    return {
        "province": {
            "key": actor.province, "name": display(actor.province) or actor.province, "colors": list(colors),
            "crest": f"/certyfikat/herb/{slug.lower()}.png",
        },
        "project_id": actor.project_id,
        "projects": projects,
        "people": people,
        "assets": assets,
        "paint": {"limit": _daily_limit(), "used": used,
                  "ready": bool(os.getenv("OPENAI_API_KEY")),
                  "jobs": [r["id"] for r in running if _now() - _utc(r["created_at"]) < R.AI_STALE]},
        "speech": bool(os.getenv("GROQ_API_KEY")),
        "improve": bool(os.getenv("ANTHROPIC_API_KEY")),
    }


def _utc(value: datetime) -> datetime:
    return value if value.tzinfo else value.replace(tzinfo=timezone.utc)


# ── obrazy ──────────────────────────────────────────────────────────────────


def _store_image(raw: bytes, kind: str) -> Dict[str, Any]:
    """Obraz sprawdzony i przepisany przez Pillow (bez EXIF); przezroczystość zostaje w PNG."""
    from PIL import Image, ImageOps

    try:
        img = Image.open(io.BytesIO(raw))
        if img.width * img.height > 60_000_000:
            raise R.Invalid("To zdjęcie jest za duże. Zmniejsz je i spróbuj ponownie.")
        img = ImageOps.exif_transpose(img)
        img.load()
    except R.Invalid:
        raise
    except Exception as exc:  # noqa: BLE001
        raise R.Invalid("Tego pliku nie da się otworzyć. Wgraj JPG, PNG albo WebP.") from exc
    alpha = "A" in img.getbands() or "transparency" in img.info
    img = img.convert("RGBA" if alpha else "RGB")
    img.thumbnail((3600, 3600), Image.Resampling.LANCZOS)
    name, ext = str(uuid.uuid4()), "png" if alpha else "jpg"
    path = _assets_dir() / f"{name}.{ext}"
    img.save(path, "PNG", optimize=True) if alpha else img.save(path, "JPEG", quality=93, optimize=True)
    small = img.copy()
    small.thumbnail((420, 420), Image.Resampling.LANCZOS)
    thumb = str(uuid.uuid4())
    small.save(_assets_dir() / f"{thumb}.{ext}", "PNG" if alpha else "JPEG", **({} if alpha else {"quality": 84}))
    return {
        "id": name, "kind": kind, "url": f"/static/course-cert/{name}.{ext}",
        "thumb_url": f"/static/course-cert/{thumb}.{ext}", "width": img.width, "height": img.height,
    }


@router.post("/course-cert/assets", summary="Wgraj obraz (tło, grafika, podpis)")
async def upload_asset(request: Request, kind: str = Query("image"), name: str = Query(""),
                       actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    if int(request.headers.get("content-length") or 0) > R.MAX_UPLOAD_BYTES:
        raise HTTPException(413, "Plik ma ponad 15 MB.")
    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > R.MAX_UPLOAD_BYTES:
            raise HTTPException(413, "Plik ma ponad 15 MB.")
    kind = kind if kind in R.ASSET_KINDS else "image"
    try:
        stored = await asyncio.to_thread(_store_image, bytes(raw), kind)
    except R.Invalid as exc:
        raise _bad(exc)
    row = {**stored, "province": actor.province, "source": "upload",
           # Podpis pamięta, czyj jest: można go położyć na kolejnym certyfikacie.
           "prompt": (" ".join(name.split())[:120] or None) if kind == "signature" else None, "created_by": actor.who}
    await database.execute(insert(A).values(**row))
    return _asset(row)


@router.delete("/course-cert/assets/{asset_id}", summary="Schowaj obraz z galerii")
async def hide_asset(asset_id: str, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    # Plik zostaje na dysku: może stać na zapisanym certyfikacie.
    await database.execute(
        update(A).where(and_(A.c.id == asset_id, A.c.province == actor.province)).values(deleted_at=_now()))
    return {"success": True}


# ── malowanie ───────────────────────────────────────────────────────────────


class PaintBody(BaseModel):
    prompt: str = ""
    shape: str = "landscape"
    style: str = "paper_gold"
    space: str = "center"
    colors: List[str] = []
    base: Optional[str] = None


@router.post("/course-cert/paint", summary="Namaluj tło (OpenAI)")
async def paint(body: PaintBody, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    if not os.getenv("OPENAI_API_KEY"):
        raise HTTPException(503, "Malowanie jest chwilowo niedostępne.")
    req = R.clean_paint(body.model_dump())
    base: Optional[bytes] = None
    if req["base"]:
        row = await database.fetch_one(select(A).where(and_(A.c.id == req["base"], A.c.province == actor.province)))
        if row is None:
            raise HTTPException(404, "Nie ma już tego tła. Namaluj nowe.")
        path = _assets_dir() / Path(row["url"]).name
        base = await asyncio.to_thread(path.read_bytes)
    job_id = str(uuid.uuid4())
    async with database.transaction():
        # Blokada na okręg: dwa równoległe kliknięcia nie przeskoczą limitu.
        await database.execute("SELECT pg_advisory_xact_lock(hashtext(:k))", {"k": f"course-cert-paint:{actor.province}"})
        if await _paint_used(actor.province) >= _daily_limit():
            raise HTTPException(429, f"Na dziś koniec: okręg może namalować {_daily_limit()} teł na dobę.")
        running = await database.fetch_val(select(func.count()).select_from(J).where(and_(
            J.c.province == actor.province, J.c.status == "painting", J.c.created_at > _now() - R.AI_STALE)))
        if (running or 0) >= R.AI_PARALLEL:
            raise HTTPException(429, "Dwa tła już się malują. Poczekaj na jedno z nich.")
        await database.execute(insert(J).values(
            id=job_id, province=actor.province, status="painting", request=req, counts=True,
            created_by=actor.who, created_at=_now()))
    task = asyncio.create_task(_run_paint(job_id, actor, req, base))
    _tasks.add(task)
    task.add_done_callback(_tasks.discard)
    return {"id": job_id, "status": "painting", "progress": 0.02}


async def _run_paint(job_id: str, actor: Actor, req: Dict[str, Any], base: Optional[bytes]) -> None:
    from app.course_cert_ai import PaintError, paint_image

    started = _now()
    values: Dict[str, Any]
    try:
        raw = await paint_image(R.paint_prompt(req), req["shape"], base)
        stored = await asyncio.to_thread(_store_image, raw, "background")
        await database.execute(insert(A).values(
            **stored, province=actor.province, source="ai", prompt=req["prompt"] or None, created_by=actor.who))
        values = {"status": "done", "asset_id": stored["id"]}
    except PaintError as exc:
        values = {"status": "failed", "error": str(exc)[:300], "counts": False}
    except Exception:  # noqa: BLE001
        logger.exception("certyfikaty: malowanie tła nie wyszło")
        values = {"status": "failed", "error": "Nie udało się namalować tła. Spróbuj jeszcze raz.", "counts": False}
    await database.execute(update(J).where(J.c.id == job_id).values(
        **values, finished_at=_now(), seconds=(_now() - started).total_seconds()))


@router.get("/course-cert/jobs/{job_id}", summary="Stan malowania")
async def job_state(job_id: str, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    row = await database.fetch_one(select(J).where(and_(J.c.id == job_id, J.c.province == actor.province)))
    if row is None:
        raise HTTPException(404, "Nie ma takiego malowania.")
    if row["status"] == "painting" and _now() - _utc(row["created_at"]) > R.AI_STALE:
        error = "Malowanie zostało przerwane. Spróbuj jeszcze raz."
        await database.execute(update(J).where(and_(J.c.id == job_id, J.c.status == "painting")).values(
            status="failed", counts=False, error=error, finished_at=_now()))
        return {"id": job_id, "status": "failed", "error": error}
    out: Dict[str, Any] = {"id": job_id, "status": row["status"], "error": row["error"], "progress": 1.0}
    if row["status"] == "painting":
        out["progress"] = R.progress(row["created_at"])
    if row["asset_id"]:
        asset = await database.fetch_one(select(A).where(A.c.id == row["asset_id"]))
        out["asset"] = _asset(asset) if asset else None
    return out


# ── dyktowanie i układ ──────────────────────────────────────────────────────

_calls: Dict[str, List[datetime]] = {}


def _within(key: str, limit: int, window: timedelta) -> bool:
    """Prosty licznik w pamięci: pilnuje rachunku, nie jest rozliczeniem."""
    now = _now()
    recent = [t for t in _calls.get(key, []) if now - t < window]
    _calls[key] = recent
    if len(recent) >= limit:
        return False
    recent.append(now)
    return True


@router.post("/course-cert/speech", summary="Dyktowanie: nagranie na tekst")
async def speech(request: Request, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    from app.mentor_speech import MAX_AUDIO_BYTES, _transcribe, speech_prompt

    raw = bytearray()
    async for chunk in request.stream():
        raw += chunk
        if len(raw) > MAX_AUDIO_BYTES:
            raise HTTPException(413, "Nagranie jest za długie. Podyktuj krócej.")
    if len(raw) < 800:
        raise HTTPException(400, "Nic nie usłyszałem. Spróbuj jeszcze raz.")
    if not _within(f"speech:{actor.province}", 60, timedelta(minutes=10)):
        raise HTTPException(429, "Za dużo nagrań naraz. Odczekaj chwilę.")
    try:
        text = await _transcribe(bytes(raw), request.headers.get("content-type"), "pl", speech_prompt([], 400))
    except HTTPException as exc:
        raise HTTPException(exc.status_code, "Rozpoznawanie mowy teraz nie działa. Wpisz tekst albo spróbuj za chwilę.") from exc
    return {"text": R.clean_speech(text)}


@router.post("/course-cert/improve", summary="Propozycje układu elementów")
async def improve(body: Dict[str, Any], actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    from app import course_cert_layout as Y

    if not os.getenv("ANTHROPIC_API_KEY"):
        raise HTTPException(503, "Układanie przez AI jest wyłączone.")
    try:
        req = Y.clean_request(body)
    except R.Invalid as exc:
        raise _bad(exc)
    if not _within(f"improve:{actor.province}", 40, timedelta(hours=24)):
        raise HTTPException(429, "Na dziś koniec propozycji AI. Gotowe układy działają dalej.")
    try:
        return {"variants": await Y.suggest(req)}
    except Y.LayoutError as exc:
        raise HTTPException(502, str(exc)) from exc


# ── linki ───────────────────────────────────────────────────────────────────


class NewLink(BaseModel):
    kind: str = "share"
    project_id: Optional[str] = None


@router.get("/course-cert/links", summary="Aktywne linki na komputer")
async def list_links(actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    _only_app(actor)
    rows = await database.fetch_all(select(L).where(and_(
        L.c.province == actor.province, L.c.kind == "share", L.c.revoked.is_(False), L.c.expires_at > _now()
    )).order_by(L.c.created_at.desc()))
    return {"links": [{"id": r["id"], "created_at": _iso(r["created_at"]), "expires_at": _iso(r["expires_at"]),
                       "last_used_at": _iso(r["last_used_at"])} for r in rows]}


@router.post("/course-cert/links", summary="Nowy link do edytora")
async def create_link(body: NewLink, request: Request, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    _only_app(actor)
    kind = body.kind if body.kind in R.LINK_TTL else "share"
    if body.project_id:
        await _project(actor, body.project_id)
    token, now = R.new_token(), _now()
    link_id, expires = str(uuid.uuid4()), now + R.LINK_TTL[kind]
    await database.execute(insert(L).values(
        id=link_id, token_hash=R.token_hash(token), province=actor.province, project_id=body.project_id,
        kind=kind, created_by=actor.who, created_at=now, expires_at=expires, revoked=False))
    return {"id": link_id, "path": f"/certyfikat#{token}", "expires_at": _iso(expires)}


@router.delete("/course-cert/links/{link_id}", summary="Unieważnij link (`all` = wszystkie na komputer)")
async def revoke_link(link_id: str, actor: Actor = Depends(_actor)) -> Dict[str, Any]:
    _only_app(actor)
    where = [L.c.province == actor.province]
    where.append(L.c.kind == "share" if link_id == "all" else L.c.id == link_id)
    await database.execute(update(L).where(and_(*where)).values(revoked=True))
    return {"success": True}


# ── strona edytora ──────────────────────────────────────────────────────────

_TYPES = {".js": "text/javascript", ".css": "text/css", ".woff2": "font/woff2", ".ttf": "font/ttf",
          ".jpg": "image/jpeg", ".png": "image/png", ".svg": "image/svg+xml"}


@lru_cache(maxsize=1)
def _page() -> str:
    digest = hashlib.sha256()
    for path in sorted(p for p in PAGE_DIR.rglob("*.*") if p.is_file()):
        digest.update(path.read_bytes())
    return (PAGE_DIR / "index.html").read_text("utf-8").replace("__V__", digest.hexdigest()[:12])


@router.get("/certyfikat", response_class=HTMLResponse, include_in_schema=False)
async def editor_page() -> HTMLResponse:
    return HTMLResponse(_page(), headers={
        "Cache-Control": "no-cache", "Referrer-Policy": "no-referrer", "X-Robots-Tag": "noindex",
        "X-Frame-Options": "DENY",
        "Content-Security-Policy": "default-src 'self'; img-src 'self' data: blob:; style-src 'self' 'unsafe-inline'; "
                                   "font-src 'self'; script-src 'self'; connect-src 'self' blob: data:; frame-ancestors 'none'",
    })


@router.get("/certyfikat/a/{name:path}", include_in_schema=False)
async def editor_file(name: str) -> Response:
    # Pierwszy człon to odcisk wersji strony: nowy adres po wdrożeniu, więc cache może być wieczny.
    head, _, rest = name.partition("/")
    versioned = bool(re.fullmatch(r"[0-9a-f]{12}", head))
    path = (PAGE_DIR / (rest if versioned else name)).resolve()
    if PAGE_DIR not in path.parents or path.suffix not in _TYPES or not path.is_file():
        raise HTTPException(404, "Nie ma takiego pliku")
    return FileResponse(path, media_type=_TYPES[path.suffix], headers={
        "Cache-Control": "public, max-age=31536000, immutable" if versioned else "public, max-age=3600"})


@router.get("/certyfikat/herb/{slug}.png", include_in_schema=False)
async def crest(slug: str) -> Response:
    path = CREST_DIR / f"{slug}.png"
    if not slug.replace("_", "").isalpha() or not path.is_file():
        raise HTTPException(404, "Nie ma takiego herbu")
    return FileResponse(path, media_type="image/png", headers={"Cache-Control": "public, max-age=604800"})
