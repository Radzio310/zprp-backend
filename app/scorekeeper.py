# app/scorekeeper.py
#
# ProEl | Scorekeeper mode - mecz EHF prowadzony w ProElu dla porównania z oficjalną relacją.
#
# Osobny tor jak `training_runs`: mecz w aplikacji ma `isTest`, więc nie dotyka ProEla,
# ZPRP ani statystyk portalu. Tu leży tylko przebieg (pełny stan ProEla) z wynikiem
# porównania z EHF. Każdy prowadzący ma własny przebieg (jeden na osobę i mecz), wielu
# może prowadzić równolegle. Zapis otwarty z miękką tożsamością w nagłówkach (jak dziennik
# ProEla i ćwiczenia), odczyt pełny tylko dla administratora.
#
# Publicznie (BAZA pod Ręką, szczegóły meczu) wychodzi wyłącznie GŁÓWNY przebieg meczu w
# kształcie osi ProEla (`MatchTimeline`) - bez nazwisk prowadzących. Główny = przypięty
# przez administratora, inaczej najbardziej zgodny z EHF (`scorekeeper_compare.pick_main`).

from __future__ import annotations

import asyncio
import json
import logging
import re
import shutil
import time
import unicodedata
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional

from fastapi import APIRouter, Body, Depends, Header, HTTPException, Query, Response
from pydantic import BaseModel, Field
from sqlalchemy import select

from app import scorekeeper_compare as C
from app.scorekeeper_links import LINK_TTL_S, link_ok, link_query
from app.scorekeeper_protocol import protocol_blob
from app.db import database, scorekeeper_run as SK
from app.release_stories import require_release_admin
from app.training_text import actor_text
from app.scorekeeper_officials import remap_officials, remap_ticker, slot_map
from app.scorekeeper_table import table_from
from app.zprp_public import event_rules as R, events as EV, proel_live_rules as L

log = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/scorekeeper", tags=["Scorekeeper"])

MAX_STATE_BYTES = 2_000_000
LIVE_WINDOW = timedelta(minutes=3)


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _iso(v: Any) -> Optional[str]:
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).isoformat()
    return str(v) if v else None


def _ts(v: Any) -> Optional[float]:
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).timestamp()
    if isinstance(v, str) and v:
        try:
            d = datetime.fromisoformat(v.replace("Z", "+00:00"))
            return (d if d.tzinfo else d.replace(tzinfo=timezone.utc)).timestamp()
        except ValueError:
            return None
    return None


def _json(v: Any) -> Any:
    if isinstance(v, str):
        try:
            return json.loads(v)
        except ValueError:
            return None
    return v


def _row(r: Any) -> Dict[str, Any]:
    d = dict(r._mapping) if hasattr(r, "_mapping") else dict(r)
    for k in ("data_json", "compare_json"):
        d[k] = _json(d.get(k))
    return d


def _owner(judge_id: str, install_id: str) -> str:
    if judge_id:
        return f"j:{judge_id}"
    if install_id:
        return f"i:{install_id}"
    raise HTTPException(400, "Brak identyfikatora prowadzącego (sędzia albo instalacja aplikacji).")


def _is_live(d: Dict[str, Any], now: Optional[datetime] = None) -> bool:
    upd = d.get("updated_at")
    if d.get("status") != "active" or not isinstance(upd, datetime):
        return False
    upd = upd if upd.tzinfo else upd.replace(tzinfo=timezone.utc)
    return (now or _now()) - upd <= LIVE_WINDOW


def _summary(d: Dict[str, Any], admin: bool = False) -> Dict[str, Any]:
    cmp_ = d.get("compare_json") or {}
    out = {
        "run_id": d["run_id"], "match_id": d["match_id"], "status": d["status"], "live": _is_live(d), "rev": d["rev"],
        "score": {"home": d["score_home"], "away": d["score_away"]}, "match_ms": d["match_ms"], "half": d["half"],
        "events_count": d["events_count"], "pct": d.get("pct"), "level": d.get("level"), "settled": d.get("settled") or 0,
        "badge": cmp_.get("badge"), "started_at": _iso(d.get("started_at")), "updated_at": _iso(d.get("updated_at")),
        "finished_at": _iso(d.get("finished_at")), "pinned": bool(d.get("pinned")),
        "practice": bool(d.get("practice")),
    }
    if admin:
        out.update({"judge_id": d.get("judge_id"), "judge_name": d.get("judge_name"), "install_id": d.get("install_id"),
                    "device": d.get("device"), "app_version": d.get("app_version")})
    return out


# ---------------------------------------------------------------- dane EHF

def _knockout(card: Dict[str, Any]) -> bool:
    """Mecz z rozstrzygnieciem (dogrywka 2 x 5, potem karne). Bez znanej fazy - nie: remisu w grupie nie dogrywamy."""
    phase = (card.get("event") or {}).get("phase")
    return bool(phase) and phase not in ("preliminary", "main")


_TOTAL_KEYS = ("matches", "goals", "shots", "saves", "gk_shots", "warnings", "two_min", "red")


def _lineup_side(lu: Optional[Dict[str, Any]], team_name: str,
                 totals: Optional[Dict[str, Dict[str, Any]]] = None) -> Dict[str, Any]:
    """Skład do ProEla; zdjęcie i dorobek w turnieju (`totals` po id EHF) tylko do pokazania w składzie."""
    lu = lu or {}
    totals = totals or {}

    def player(p: Dict[str, Any]) -> Dict[str, Any]:
        t = totals.get(str(p.get("id") or "")) or {}
        return {"number": p.get("number"), "first_name": p.get("first_name"), "last_name": p.get("last_name"),
                "position": p.get("position"), "goalkeeper": bool(p.get("goalkeeper")), "captain": bool(p.get("captain")),
                "photo": p.get("photo") or t.get("photo"),
                "tournament": {k: int(t.get(k) or 0) for k in _TOTAL_KEYS} if t else None}

    return {
        "nation": lu.get("nation"), "team_name": team_name,
        "players": [player(p) for p in lu.get("players") or []],
        # Litery spoza A-E (EHF: do H, z dziurami) na wolnych miejscach A-E - aplikacja zna tylko A-E.
        "officials": [{"letter": o.get("letter"), "name": o.get("name")} for o in remap_officials(lu.get("officials"))],
    }



def setup_view(detail: Dict[str, Any], totals: Optional[Dict[str, Dict[str, Dict[str, Any]]]] = None) -> Dict[str, Any]:
    """Co aplikacja wczytuje do ProEla i czego jeszcze brakuje (czyste - test bez sieci).

    `totals`: {"home"|"away": {id EHF: dorobek w turnieju}} - zdjęcia i liczby do pełnego składu."""
    card = detail["match"]
    lineups = detail.get("lineups") or {}
    totals = totals or {}
    home = _lineup_side(lineups.get("home"), card["home_team_name"], totals.get("home"))
    away = _lineup_side(lineups.get("away"), card["away_team_name"], totals.get("away"))
    missing: List[str] = []
    for side in (home, away):
        if not side["players"]:
            missing.append(f"Skład: {side['team_name']}")
        elif not side["officials"]:
            missing.append(f"Osoby towarzyszące: {side['team_name']}")
    if not detail.get("referees"):
        missing.append("Sędziowie")
    knockout = _knockout(card)
    return {
        "match": card,
        "state": detail.get("state"),
        "home": home,
        "away": away,
        "referees": detail.get("referees") or [],
        "delegates": detail.get("delegates") or [],
        "ready": bool(home["players"] and away["players"]),
        "missing": missing,
        # `overtime`/`shootout` zostają dla starszych buildów; nowe pozwalają na remis, dogrywkę i karne
        # zawsze, a `ending` mówi tylko, co podpowiedzieć przy remisie.
        "rules": {"half_min": 30, "timeouts": 3, "overtime": knockout, "shootout": knockout,
                  "ending": "overtime" if knockout else "draw"},
        "pod_reka_url": f"https://www.bazapodreka.app/mecze/{card['match_id']}",
    }


async def _totals(detail: Dict[str, Any]) -> Dict[str, Dict[str, Dict[str, Any]]]:
    """Dorobek obu składów w turnieju; brak danych nie blokuje wejścia do meczu."""
    try:
        from app.zprp_public import event_stats as ES

        parsed = R.parse_match_id(detail["match"]["match_id"])
        s = await EV._state(parsed[0]) if parsed else None
        if not s:
            return {}
        cards, details = s["full"]["matches"], s["details"]
        lineups = detail.get("lineups") or {}
        return {side: ES.player_totals(cards, details, (lineups.get(side) or {}).get("nation")
                                       or detail["match"].get(f"{side}_nation")) for side in ("home", "away")}
    except Exception as exc:  # noqa: BLE001 - statystyki to dodatek
        log.warning("[scorekeeper] dorobek składów: %s", exc)
        return {}


async def _detail(match_id: str) -> Dict[str, Any]:
    if not R.parse_match_id(match_id):
        raise HTTPException(404, "Nie znaleziono meczu")
    return await EV.event_match(match_id)


async def _ticker(match_id: str) -> Dict[str, Any]:
    try:
        ticker = await EV.event_ticker(match_id)
        # Oficjele EHF przeniesieni na miejsca A-E tak samo jak w składzie z `setup`.
        try:
            lineups = (await EV.event_match(match_id)).get("lineups") or {}
            maps = {side: slot_map((lineups.get(side) or {}).get("officials")) for side in ("home", "away")}
            return remap_ticker(ticker, maps)
        except Exception as exc:  # noqa: BLE001 - bez składu porównujemy litery jak są
            log.warning("[scorekeeper] litery oficjeli %s: %s", match_id, exc)
            return ticker
    except HTTPException:
        raise
    except Exception as exc:  # noqa: BLE001 - porównanie bez EHF to „brak danych", nie błąd zapisu
        log.warning("[scorekeeper] relacja %s: %s", match_id, exc)
        return {"events": [], "state": "scheduled"}


def _saved_at(state: Dict[str, Any]) -> Optional[float]:
    try:
        v = float(state.get("savedAtMs") or 0)
    except (TypeError, ValueError):
        return None
    return v / 1000.0 if v > 0 else None


def _compare(d: Dict[str, Any], ticker: Dict[str, Any]) -> Dict[str, Any]:
    state = d.get("data_json") or {}
    res = C.compare(state.get("protocol") or [], ticker, now_ts=time.time(), ehf_updated_ts=_ts(ticker.get("updated_at")),
                    our_clock_ms=d.get("match_ms"), finished=d.get("status") == "finished",
                    clock_log=state.get("clockLog"), saved_at=_saved_at(state),
                    accepted=((state.get("matchConfig") or {}).get("scorekeeper") or {}).get("accepted") or [])
    res["ehf_updated_at"] = ticker.get("updated_at")
    res["ehf_fetched_at"] = ticker.get("fetched_at")
    res["badge"] = C.badge(res)
    return res


def _light(res: Dict[str, Any]) -> Dict[str, Any]:
    """To, co odkładamy w wierszu i oddajemy przy autozapisie (bez pełnej listy wierszy)."""
    return {k: res.get(k) for k in ("level", "pct", "counts", "settled", "offset_sec", "stale_min", "ehf_state",
                                     "ehf_horizon", "score", "first_divergence", "final", "ehf_updated_at", "badge",
                                     "clock")}


def timeline_view(d: Dict[str, Any]) -> Dict[str, Any]:
    """Przebieg w kształcie osi ProEla z portalu (`MatchTimeline`) - te same wykresy co mecze ZPRP."""
    blob = d.get("data_json") or {}
    tl = L.timeline(blob, True)
    phase = "finished" if d.get("status") == "finished" else ("live" if _is_live(d) else "stale")
    return {
        "token": f"sk-{d['run_id']}-{d['rev']}",
        "available": bool(tl["events"]) or phase == "live",
        "phase": phase,
        "proel_status": "finished" if phase == "finished" else "in_progress",
        "updated_at": _iso(d.get("updated_at")),
        "sides": "direct",
        "half_ms": tl["half_ms"],
        "events": tl["events"],
        "shootout": tl["shootout"],
        "board": L.board(blob, True) if blob else None,
        "changed": True,
        "server_now": _now().isoformat(),
    }


async def _runs_of(match_id: str) -> List[Dict[str, Any]]:
    rows = await database.fetch_all(select(SK).where(SK.c.match_id == match_id).order_by(SK.c.started_at))
    return [_row(r) for r in rows]


def _main_candidates(runs: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Przebiegi, które mogą być głównym: z zapisem i nie trening (mecz prowadzony po zakończeniu)."""
    return [r for r in runs if r["events_count"] > 0 and not r.get("practice")]


async def _main_of(match_id: str) -> Optional[Dict[str, Any]]:
    return C.pick_main(_main_candidates(await _runs_of(match_id)))


def _pdf_pages(data_json: Optional[Dict[str, Any]]) -> int:
    """Ile kartek ma protokół PDF: dwie, plus każdy etap dogrywki, plus karne."""
    if not data_json:
        return 0
    from app.results import _overtime_events, _shootout_needed

    try:
        return 2 + len(_overtime_events(data_json)) + (1 if _shootout_needed(data_json) else 0)
    except Exception:  # noqa: BLE001 - licznik kartek to ozdoba, nie może wywrócić wejścia
        return 2


async def _run(run_id: str) -> Dict[str, Any]:
    r = await database.fetch_one(select(SK).where(SK.c.run_id == run_id))
    if not r:
        raise HTTPException(404, "Nie znaleziono przebiegu")
    return _row(r)


# ---------------------------------------------------------------- prowadzący (aplikacja)

@router.get("/match/{match_id}/setup", summary="Dane EHF do wczytania w ProElu (Scorekeeper mode)")
async def get_setup(match_id: str, x_judge_id: str = Header(default=""), x_installation_id: str = Header(default="")) -> Dict[str, Any]:
    detail = await _detail(match_id)
    out = setup_view(detail, await _totals(detail))
    judge, install = actor_text(x_judge_id, 80), actor_text(x_installation_id, 120)
    out["mine"] = None
    if judge or install:
        r = await database.fetch_one(select(SK).where(SK.c.match_id == match_id, SK.c.owner_key == _owner(judge, install)))
        out["mine"] = _summary(_row(r)) if r else None
    # Protokół PDF tylko wtedy, gdy mecz ma już główny przebieg w ProElu.
    main = await _main_of(match_id)
    out["protocol"] = {"pages": _pdf_pages(main.get("data_json")), "score": {"home": main["score_home"],
                       "away": main["score_away"]}} if main else None
    # Mecz zakończony: nowe prowadzenie będzie treningiem.
    out["practice"] = (out.get("match") or {}).get("status") == "finished"
    out["rules"]["entries"] = await _track_entries(match_id)
    out["table"] = await _table_officials(match_id, detail)
    return out


async def _table_officials(match_id: str, detail: Dict[str, Any]) -> List[Dict[str, Any]]:
    report_table = (detail.get("report") or {}).get("table")
    people: Optional[List[Dict[str, Any]]] = None
    try:
        parsed = R.parse_match_id(match_id)
        if parsed:
            board = await EV._duty_board(parsed[0])
            item = next((it for it in board.get("items") or [] if it.get("match_id") == match_id), None)
            people = (item or {}).get("people")
    except Exception as exc:  # noqa: BLE001 - obsada to dodatek, nie blokuje wejścia
        log.warning("[scorekeeper] obsada stolikowa: %s", exc)
    return table_from(report_table, people)


async def _track_entries(match_id: str) -> bool:
    """Domyślne oznaczanie wejść z ustawień wydarzenia (brak ustawienia = bez wejść)."""
    try:
        from app.zprp_public import event_store as ES

        parsed = R.parse_match_id(match_id)
        if not parsed:
            return False
        return bool(((await ES.proel_settings()).get(parsed[0]) or {}).get("track_entries", False))
    except Exception as exc:  # noqa: BLE001 - ustawienie to dodatek, nie blokuje wejścia
        log.warning("[scorekeeper] ustawienie wejść: %s", exc)
        return False


class RunIn(BaseModel):
    match_id: str
    device: Optional[str] = None
    appVersion: Optional[str] = None


@router.post("/runs", summary="Rozpocznij albo wznów własny przebieg meczu")
async def post_run(body: RunIn, x_judge_id: str = Header(default=""), x_installation_id: str = Header(default=""),
                   x_actor_name: str = Header(default="")) -> Dict[str, Any]:
    judge, install, name = actor_text(x_judge_id, 80), actor_text(x_installation_id, 120), actor_text(x_actor_name, 120)
    owner = _owner(judge, install)
    detail = await _detail(body.match_id)
    mine = select(SK).where(SK.c.match_id == body.match_id, SK.c.owner_key == owner).order_by(SK.c.id)
    r = await database.fetch_one(mine)
    if r:
        d = _row(r)
        return {**_summary(d), "data": d.get("data_json"), "resumed": True}
    run_id = uuid.uuid4().hex
    await database.execute(SK.insert().values(
        run_id=run_id, match_id=body.match_id, event_slug=detail["match"]["event"]["slug"], owner_key=owner,
        practice=(detail.get("match") or {}).get("status") == "finished",
        judge_id=judge or None, judge_name=name or None, install_id=install or None,
        device=(body.device or "")[:80] or None, app_version=(body.appVersion or "")[:40] or None,
    ))
    # Dwa równoczesne starty tej samej osoby (podwójne dotknięcie, dwa żądania z kolejki):
    # zostaje najstarszy przebieg, żeby autozapis nie rozjechał się na dwa wiersze.
    first = _row(await database.fetch_one(mine))
    if first["run_id"] != run_id:
        await database.execute(SK.delete().where(SK.c.run_id == run_id))
        return {**_summary(first), "data": first.get("data_json"), "resumed": True}
    return {**_summary(await _run(run_id)), "data": None, "resumed": False}


class SaveIn(BaseModel):
    rev: int = 0
    status: str = "active"
    scoreHome: int = 0
    scoreGuest: int = 0
    matchMs: int = 0
    half: int = 1
    eventsCount: int = 0
    dataJson: Optional[Dict[str, Any]] = Field(default=None)


@router.put("/runs/{run_id}", summary="Autozapis przebiegu + skrót porównania z EHF")
async def put_run(run_id: str, body: SaveIn, x_judge_id: str = Header(default=""),
                  x_installation_id: str = Header(default="")) -> Dict[str, Any]:
    d = await _run(run_id)
    if d["owner_key"] != _owner(actor_text(x_judge_id, 80), actor_text(x_installation_id, 120)):
        raise HTTPException(403, "To nie jest Twój przebieg.")
    if body.dataJson is not None and len(json.dumps(body.dataJson).encode("utf-8")) > MAX_STATE_BYTES:
        raise HTTPException(413, "Stan meczu jest za duży.")
    if body.rev < d["rev"]:
        # Starsza kopia z kolejki (telefon był offline) - nie cofamy nowszego zapisu.
        return {**_summary(d), "stale": True}
    status = "finished" if body.status == "finished" else "active"
    now = _now()
    values: Dict[str, Any] = {"rev": body.rev, "status": status, "score_home": body.scoreHome, "score_away": body.scoreGuest,
                              "match_ms": max(0, body.matchMs), "half": body.half, "events_count": max(0, body.eventsCount),
                              "updated_at": now}
    if body.dataJson is not None:
        values["data_json"] = body.dataJson
        d["data_json"] = body.dataJson
    if status == "finished" and not d.get("finished_at"):
        values["finished_at"] = now
    d.update({k: v for k, v in values.items() if k != "data_json"})
    res = _compare(d, await _ticker(d["match_id"]))
    light = _light(res)
    light["clock_hist"] = C.clock_history(_json(d.get("compare_json")) or {}, res.get("clock"))
    values.update({"compare_json": light, "pct": res["pct"], "settled": res["settled"], "level": res["level"]})
    await database.execute(SK.update().where(SK.c.run_id == run_id).values(**values))
    return {**_summary({**d, **values}), "compare": light, "stale": False}


@router.get("/runs/{run_id}/compare", summary="Pełne porównanie z EHF (rozwinięta plakietka, podsumowanie)")
async def get_compare(run_id: str, x_judge_id: str = Header(default=""), x_installation_id: str = Header(default="")) -> Dict[str, Any]:
    d = await _run(run_id)
    if d["owner_key"] != _owner(actor_text(x_judge_id, 80), actor_text(x_installation_id, 120)):
        raise HTTPException(403, "To nie jest Twój przebieg.")
    res = _compare(d, await _ticker(d["match_id"]))
    return {"run": _summary(d), "compare": res, "timeline": timeline_view(d)}


@router.get("/mine", summary="Moje przebiegi (znacznik „wznów” na kafelku EHF)")
async def get_mine(x_judge_id: str = Header(default=""), x_installation_id: str = Header(default="")) -> Dict[str, Any]:
    owner = _owner(actor_text(x_judge_id, 80), actor_text(x_installation_id, 120))
    rows = await database.fetch_all(select(SK).where(SK.c.owner_key == owner).order_by(SK.c.updated_at.desc()).limit(100))
    return {"items": [_summary(_row(r)) for r in rows]}


# ---------------------------------------------------------------- publicznie (BAZA pod Ręką)

@router.get("/match/{match_id}/timeline", summary="Główny przebieg meczu w kształcie osi ProEla")
async def get_public_timeline(match_id: str) -> Dict[str, Any]:
    main = await _main_of(match_id)
    if not main:
        return {"token": "sk-none", "available": False, "phase": None, "events": [], "shootout": None,
                "scorekeeper": None, "changed": True, "server_now": _now().isoformat()}
    runs = await _runs_of(match_id)
    return {**timeline_view(main),
            "scorekeeper": {"runs": len(runs), "live": sum(1 for r in runs if _is_live(r) and not r.get("practice")),
                            "pct": main.get("pct"),
                            "level": main.get("level"), "final": bool((main.get("compare_json") or {}).get("final"))}}


# ---------------------------------------------------------------- protokół PDF (każdy)
#
# Ten sam wydruk co protokół ProEla (`results._render_protocol_pdf`), ale bez dziennika
# protokołów, podpisu i wpisów meczu - to zapis nieoficjalny. Obsada z oficjalnych danych
# EHF (sędziowie, dwaj delegaci, sekretarz i mierzący czas z protokołu EHF), bez podpisów.
# Nazwisk prowadzących zapis nie drukujemy. PDF jest w pamięci per mecz i wersję głównego
# przebiegu, więc kolejne pobrania nie odpalają LibreOffice.

_PDF_CACHE: Dict[str, Any] = {}
_PDF_CACHE_MAX = 24
_PDF_LOCKS: Dict[str, asyncio.Lock] = {}


def _pdf_filename(card: Dict[str, Any]) -> str:
    raw = f"Protokol_{card.get('home_team_name') or ''}-{card.get('away_team_name') or ''}"
    base = re.sub(r"[^0-9A-Za-z._-]+", "_", unicodedata.normalize("NFKD", raw).encode("ascii", "ignore").decode())
    return f"{base.strip('_') or 'Protokol'}.pdf"


async def _pdf_response(d: Dict[str, Any]) -> Response:
    """PDF przebiegu `d` - z pamięci, gdy ta wersja przebiegu była już drukowana."""
    if not d.get("data_json"):
        raise HTTPException(404, "Brak przebiegu ProEla dla tego meczu")
    key, token = d["run_id"], f"{d['run_id']}-{d['rev']}"
    lock = _PDF_LOCKS.setdefault(key, asyncio.Lock())
    async with lock:
        hit = _PDF_CACHE.get(key)
        if not hit or hit["token"] != token:
            from app.results import _render_protocol_pdf, _warsaw_now

            detail = await _detail(d["match_id"])
            now = _warsaw_now().strftime("%d.%m.%Y %H:%M")
            td, pdf_path, _core = await _render_protocol_pdf(
                protocol_blob(d["data_json"], detail),
                generated_by="",
                generated_at=now,
                footer=f"ProEl | Scorekeeper mode · zapis nieoficjalny · wygenerowano {now}",
            )
            try:
                with open(pdf_path, "rb") as fh:  # noqa: ASYNC230 - plik lokalny, kilkaset KB
                    content = fh.read()
            finally:
                shutil.rmtree(td, ignore_errors=True)
            while len(_PDF_CACHE) >= _PDF_CACHE_MAX:
                _PDF_CACHE.pop(next(iter(_PDF_CACHE)))
            hit = {"token": token, "content": content, "filename": _pdf_filename(detail.get("match") or {})}
            _PDF_CACHE[key] = hit
    return Response(
        content=hit["content"],
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="{hit["filename"]}"', "Cache-Control": "no-store"},
    )


@router.get("/match/{match_id}/protocol.pdf", summary="Protokół PDF głównego przebiegu (z dogrywką i karnymi)")
async def get_protocol_pdf(match_id: str) -> Response:
    main = await _main_of(match_id)
    if not main:
        raise HTTPException(404, "Brak przebiegu ProEla dla tego meczu")
    return await _pdf_response(main)


@router.get("/runs/{run_id}/protocol.pdf", summary="Protokół PDF własnego przebiegu (podsumowanie w aplikacji)")
async def get_run_protocol_pdf(run_id: str, x_judge_id: str = Header(default=""),
                               x_installation_id: str = Header(default=""),
                               t: str = Query(default=""), exp: int = Query(default=0)) -> Response:
    """Właściciel po nagłówkach albo podpisany link (systemowe pobieranie na telefonie nie niesie nagłówków)."""
    d = await _run(run_id)
    if not (t and link_ok(run_id, exp, t)) and d["owner_key"] != _owner(
        actor_text(x_judge_id, 80), actor_text(x_installation_id, 120)
    ):
        raise HTTPException(403, "To nie jest Twój przebieg.")
    return await _pdf_response(d)


@router.post("/runs/{run_id}/protocol-link", summary="Krótko ważny link do PDF własnego przebiegu (pobieranie do folderu Pobrane)")
async def post_run_protocol_link(run_id: str, x_judge_id: str = Header(default=""),
                                 x_installation_id: str = Header(default="")) -> Dict[str, Any]:
    d = await _run(run_id)
    if d["owner_key"] != _owner(actor_text(x_judge_id, 80), actor_text(x_installation_id, 120)):
        raise HTTPException(403, "To nie jest Twój przebieg.")
    if not d.get("data_json"):
        raise HTTPException(404, "Brak przebiegu ProEla dla tego meczu")
    return {"query": link_query(run_id), "expires_in": LINK_TTL_S}


# ---------------------------------------------------------------- administrator

async def _cards() -> Dict[str, Dict[str, Any]]:
    out: Dict[str, Dict[str, Any]] = {}
    for s in await EV._visible():
        for c in s["full"]["matches"]:
            out[c["match_id"]] = c
    return out


def _card_short(c: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    if not c:
        return None
    keys = ("match_id", "home_team_name", "away_team_name", "home_iso2", "away_iso2", "home_nation", "away_nation",
            "scheduled_at", "status", "score_home", "score_away", "number_label", "round_name", "hall_name", "city")
    return {k: c.get(k) for k in keys}


@router.get("/admin/overview", summary="Scorekeeper: na żywo i historia (admin)")
async def admin_overview(_admin: str = Depends(require_release_admin)) -> Dict[str, Any]:
    rows = [_row(r) for r in await database.fetch_all(select(SK).order_by(SK.c.updated_at.desc()).limit(2000))]
    cards = await _cards()
    by_match: Dict[str, List[Dict[str, Any]]] = {}
    for r in rows:
        by_match.setdefault(r["match_id"], []).append(r)
    matches = []
    for mid, runs in by_match.items():
        main = C.pick_main(_main_candidates(runs))
        matches.append({
            "match": _card_short(cards.get(mid)) or {"match_id": mid},
            "runs": len(runs), "people": len({r["owner_key"] for r in runs}), "live": sum(1 for r in runs if _is_live(r) and not r.get("practice")),
            "best_pct": max([r["pct"] for r in runs if r.get("pct") is not None] or [None], key=lambda v: -1 if v is None else v),
            "main_run_id": main["run_id"] if main else None, "pinned": bool(main and main.get("pinned")),
            "last_at": _iso(max(r["updated_at"] for r in runs)),
        })
    matches.sort(key=lambda m: (m["live"] > 0, m["last_at"] or ""), reverse=True)
    live = [{**_summary(r, admin=True), "match": _card_short(cards.get(r["match_id"]))} for r in rows if _is_live(r) and not r.get("practice")]
    return {"live": live, "matches": matches,
            "totals": {"runs": len(rows), "people": len({r["owner_key"] for r in rows}), "matches": len(matches), "live": len(live)}}


@router.get("/admin/match/{match_id}", summary="Scorekeeper: przebiegi jednego meczu (admin)")
async def admin_match(match_id: str, _admin: str = Depends(require_release_admin)) -> Dict[str, Any]:
    runs = await _runs_of(match_id)
    main = C.pick_main(_main_candidates(runs))
    cards = await _cards()
    return {"match": _card_short(cards.get(match_id)) or {"match_id": match_id},
            "main_run_id": main["run_id"] if main else None, "pinned": bool(main and main.get("pinned")),
            "runs": [_summary(r, admin=True) for r in sorted(runs, key=lambda r: (-(r.get("pct") or -1), r["started_at"]))]}


@router.get("/admin/runs/{run_id}", summary="Scorekeeper: pełny przebieg z porównaniem i osią (admin)")
async def admin_run(run_id: str, _admin: str = Depends(require_release_admin)) -> Dict[str, Any]:
    d = await _run(run_id)
    res = _compare(d, await _ticker(d["match_id"]))
    res["clock_hist"] = (_json(d.get("compare_json")) or {}).get("clock_hist") or []
    return {"run": _summary(d, admin=True), "compare": res, "timeline": timeline_view(d), "data": d.get("data_json")}


@router.delete("/admin/runs/{run_id}", summary="Scorekeeper: usuń przebieg (admin)")
async def admin_delete_run(run_id: str, _admin: str = Depends(require_release_admin)) -> Dict[str, Any]:
    """Usuwa przebieg na stałe (np. próbny start). Telefon prowadzącego przy następnym
    wejściu zakłada nowy przebieg i przenosi do niego swój lokalny zapis."""
    d = await _run(run_id)
    await database.execute(SK.delete().where(SK.c.run_id == run_id))
    main = await _main_of(d["match_id"])
    return {"deleted": run_id, "match_id": d["match_id"], "main_run_id": main["run_id"] if main else None}


@router.put("/admin/match/{match_id}/main", summary="Scorekeeper: przypnij główny przebieg (admin)")
async def admin_pin(match_id: str, body: Dict[str, Any] = Body(...), _admin: str = Depends(require_release_admin)) -> Dict[str, Any]:
    run_id = body.get("run_id")
    async with database.transaction():
        await database.execute(SK.update().where(SK.c.match_id == match_id).values(pinned=False))
        if run_id:
            d = await _run(str(run_id))
            if d["match_id"] != match_id:
                raise HTTPException(400, "Ten przebieg dotyczy innego meczu.")
            if d.get("practice"):
                raise HTTPException(400, "Przebieg treningowy nie może być główny.")
            await database.execute(SK.update().where(SK.c.run_id == str(run_id)).values(pinned=True))
    main = await _main_of(match_id)
    return {"main_run_id": main["run_id"] if main else None, "pinned": bool(main and main.get("pinned"))}
