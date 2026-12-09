"""
Wyniki egzaminu z Discorda dołączane do egzaminu BAZA (09.12.2026) - dane z bazy.

Reguły (odczyt pliku, dopasowanie nazwisk, kształt podejścia): `app/exam_discord_rules.py`.
Tabela: `app/exam_discord_tables.py`. Trasy: `app/exam_results.py` (prefiks /exams).

Przepływ w teczce komisji: „Dołącz wyniki z Discorda" -> plik -> PODGLĄD (pewne / do wyboru /
gość, wynik z BAZA obok) -> ZATWIERDŹ (ten sam plik + decyzje komisji). Bez przechowywania
podglądu na serwerze: zatwierdzenie czyta plik jeszcze raz, więc nic nie wygasa i nic nie
wisi w pamięci procesu. Ponowny import zastępuje poprzedni (plik z bota jest narastający);
decyzje z poprzedniego importu podpowiadają się same.

Bramki: podgląd, zatwierdzenie i cofnięcie - prawo zarządzania egzaminem (`_managed_exam`),
stan importu - odczyt wyników (`read=True`). Brak tabeli (stara baza testowa) = brak wyników
z Discorda, raport działa dalej.
"""

from __future__ import annotations

import json
import logging
import uuid
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Set

from sqlalchemy import MetaData, and_, delete, select

from app import exam_discord_rules as R
from app import exam_service as S
from app.exam_discord_tables import define_tables
from app.exam_rules import ExamError
from app.settlement_province import display

logger = logging.getLogger(__name__)

(_T,) = define_tables(MetaData())


def _err(error: R.DiscordSheetError) -> ExamError:
    return ExamError("DISCORD_FILE", str(error), 422)


async def _rows(st: S.Store, exam_ids: List[str], judge_id: Optional[str] = None) -> List[Dict[str, Any]]:
    if not exam_ids:
        return []
    q = select(_T).where(and_(_T.c.exam_id.in_(exam_ids), _T.c.source == R.SOURCE))
    if judge_id is not None:
        q = q.where(_T.c.judge_id == judge_id)
    try:
        raw = await st.database.fetch_all(q)
    except Exception:  # noqa: BLE001 - brak tabeli nie może położyć raportu ani kartoteki
        logger.warning("egzamin: odczyt wynikow z Discorda nieudany", exc_info=True)
        return []
    out = []
    for r in raw:
        row = S._row(r)
        row["meta"] = S._loads(row.get("meta_json"), {}) or {}
        row["started_at"] = S._dt(row.get("started_at"))
        out.append(row)
    return out


async def judge_ids(st: S.Store, exam_id: str) -> Set[str]:
    """Numery sędziów z wynikiem z Discorda (nie są „nieobecni")."""
    return {S._s(r["judge_id"]) for r in await _rows(st, [exam_id]) if r.get("judge_id")}


async def _roster(st: S.Store, exam: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Sędziowie okręgów egzaminu (wycinek komisji okręgu przy egzaminie krajowym), z okręgiem."""
    provinces = [exam["cut_province"]] if exam.get("cut_province") else S._exam_provinces(exam)
    out: List[Dict[str, Any]] = []
    seen: Set[str] = set()
    for prov in provinces:
        for j in await st.judges(prov):
            jid = S._s(j.get("judge_id"))
            if jid and jid not in seen:
                seen.add(jid)
                out.append({**j, "judge_id": jid, "province": prov})
    return out


async def _baza_best(st: S.Store, exam_id: str) -> Dict[str, Dict[str, Any]]:
    a = st.t.attempts
    best: Dict[str, Dict[str, Any]] = {}
    for raw in await st.database.fetch_all(select(a.c.judge_id, a.c.percent, a.c.passed).where(and_(
            a.c.exam_id == exam_id, a.c.status != "in_progress", S._live(a)))):
        r = S._row(raw)
        if r["percent"] is None:
            continue
        jid = S._s(r["judge_id"])
        if jid not in best or float(r["percent"]) > float(best[jid]["percent"]):
            best[jid] = {"percent": float(r["percent"]), "passed": bool(r["passed"])}
    return best


def _status(rows: List[Mapping[str, Any]]) -> Dict[str, Any]:
    if not rows:
        return {"imported": False, "count": 0, "matched": 0, "guests": 0, "passed": 0}
    last = max(rows, key=lambda r: S._iso(r.get("created_at")) or "")
    meta = last.get("meta") or {}
    return {
        "imported": True, "count": len(rows), "matched": sum(1 for r in rows if r.get("judge_id")),
        "guests": sum(1 for r in rows if not r.get("judge_id")), "passed": sum(1 for r in rows if r.get("passed")),
        "imported_at": S._iso(last.get("created_at")), "imported_by_name": last.get("imported_by_name"),
        "filename": meta.get("filename"), "source_exam": meta.get("source_exam"),
    }


async def status(st: S.Store, who: S.Who, exam_id: str) -> Dict[str, Any]:
    exam = await S._managed_exam(st, who, exam_id, read=True)
    rows = [r for r in await _rows(st, [exam_id]) if S._in_cut(r.get("province"), exam["cut_province"])]
    return {"exam_id": exam_id, **_status(rows)}


async def _prepare(st: S.Store, exam: Mapping[str, Any], data: bytes, filename: str) -> Dict[str, Any]:
    try:
        sheet = R.parse_sheet(data, filename)
    except R.DiscordSheetError as error:
        raise _err(error) from error
    if not sheet["rows"]:
        missed = sheet["skipped"]["missed"]
        raise ExamError("DISCORD_EMPTY", "W pliku nie ma żadnego wyniku do dołączenia"
                        + (f" - {missed} os. ma status MISSED (nie pisali)." if missed else "."), 422)
    roster = await _roster(st, exam)
    # Decyzje poprzedniego importu po kluczu nazwiska Z PLIKU (wiersz osoby z listy ma klucz „#numer").
    previous = {(r["meta"].get("file_name_key") or r["name_key"]): (S._s(r["judge_id"]) or None)
                for r in await _rows(st, [exam["id"]])}
    pass_percent = float(exam["config"]["pass_percent"])
    items = R.match_rows(sheet["rows"], roster, pass_percent=pass_percent, previous=previous,
                         baza_best=await _baza_best(st, exam["id"]))
    return {"sheet": sheet, "roster": roster, "items": items, "pass_percent": pass_percent, "previous": bool(previous)}


def _warnings(exam: Mapping[str, Any], sheet: Mapping[str, Any]) -> List[str]:
    out = []
    qc_file, qc_exam = sheet.get("question_count"), exam["config"].get("question_count")
    if qc_file and qc_exam and int(qc_file) != int(qc_exam):
        out.append(f"Na Discordzie było {qc_file} pytań, w BAZA {qc_exam} - wyniki porównujemy procentem.")
    pools = sorted({int(r["pool"]) for r in sheet["rows"]})
    if len(pools) > 1:
        out.append("Osoby w pliku miały różną liczbę pytań (" + ", ".join(str(p) for p in pools) + ") - liczy się procent.")
    return out


async def preview(st: S.Store, who: S.Who, exam_id: str, data: bytes, filename: str = "") -> Dict[str, Any]:
    exam = await S._managed_exam(st, who, exam_id)
    prep = await _prepare(st, exam, data, filename)
    sheet = prep["sheet"]
    return {
        "exam_id": exam_id,
        "file": {k: sheet.get(k) for k in ("exam", "description", "question_count", "generated", "filename", "sheet")},
        "pass_percent": prep["pass_percent"],
        "rows": prep["items"],
        "counts": R.counts(prep["items"]),
        "skipped": sheet["skipped"],
        "warnings": _warnings(exam, sheet),
        "replaces": _status(await _rows(st, [exam_id])) if prep["previous"] else None,
        #: Lista okręgu do ręcznego wskazania osoby (wyszukiwarka w podglądzie).
        "roster": [{"judge_id": j["judge_id"], "name": S._s(j.get("full_name")) or j["judge_id"],
                    "photo": j.get("photo_url") or None} for j in prep["roster"]],
    }


async def confirm(st: S.Store, who: S.Who, exam_id: str, data: bytes, filename: str, decisions_raw: Any,
                  now: Optional[datetime] = None) -> Dict[str, Any]:
    now = now or S.utcnow()
    exam = await S._managed_exam(st, who, exam_id)
    prep = await _prepare(st, exam, data, filename)
    try:
        decisions = R.clean_decisions(decisions_raw)
    except R.DiscordSheetError as error:
        raise _err(error) from error
    by_id = {j["judge_id"]: j for j in prep["roster"]}
    chosen: Dict[str, Dict[str, Any]] = {}  # klucz osoby (numer albo nazwisko gościa) -> najlepszy wiersz
    open_rows = []
    for it in prep["items"]:
        if it["row"] in decisions:
            jid = decisions[it["row"]]
        elif it["status"] == "choose":
            open_rows.append(it["display_name"])
            continue
        else:
            jid = (it["judge"] or {}).get("judge_id")
        if jid is not None and jid not in by_id:
            raise ExamError("DISCORD_UNKNOWN_JUDGE", f"{it['display_name']}: wskazanej osoby nie ma na liście okręgu egzaminu.", 422)
        key = f"j:{jid}" if jid else f"g:{it['name_key']}"
        cur = chosen.get(key)
        if cur is None or float(it["percent"]) > float(cur["percent"]):
            chosen[key] = {**it, "judge_id": jid}
    if open_rows:
        raise ExamError("DISCORD_UNRESOLVED", f"Wskaż osobę albo „gość” dla: {', '.join(open_rows[:5])}"
                        + (f" i {len(open_rows) - 5} innych." if len(open_rows) > 5 else "."), 409, {"open": len(open_rows)})

    sheet = prep["sheet"]
    import_id = uuid.uuid4().hex
    home = display(S._s(exam.get("province"))) or exam.get("cut_province") or S._s(exam.get("province")) or None
    values = []
    used_keys: Set[str] = set()
    for it in chosen.values():
        jid = it["judge_id"]
        j = by_id.get(jid) if jid else None
        # Klucz wiersza: osoba z listy - jej numer (dwa zapisy nazwiska nie dają dwóch wierszy), gość - nazwisko.
        name_key = f"#{jid}" if jid else it["name_key"]
        if name_key in used_keys:
            continue
        used_keys.add(name_key)
        values.append({
            "id": uuid.uuid4().hex, "exam_id": exam_id, "source": R.SOURCE, "name_key": name_key,
            "source_name": it["source_name"], "display_name": S._s(j.get("full_name")) if j else it["display_name"],
            "judge_id": jid, "province": (j or {}).get("province") or home, "role": it.get("role"),
            "correct": int(it["correct"]), "pool": int(it["pool"]), "percent": float(it["percent"]),
            "passed": bool(it["passed"]), "started_at": S._dt(it.get("started_at")), "duration_s": it.get("duration_s"),
            "meta_json": json.dumps({"source_result": it.get("source_result"), "presence": it.get("presence"),
                                     "mic": it.get("mic"), "camera": it.get("camera"), "row": it["row"],
                                     "file_name_key": it["name_key"], "filename": filename or None,
                                     "source_exam": sheet.get("exam"), "generated": sheet.get("generated")},
                                    ensure_ascii=False),
            "import_id": import_id, "imported_by": S._s(who.judge_id) or None, "imported_by_name": who.name or None,
            "created_at": now,
        })
    async with st.database.transaction():
        await st.database.execute(delete(_T).where(and_(_T.c.exam_id == exam_id, _T.c.source == R.SOURCE)))
        if values:
            await st.database.execute_many(_T.insert(), values)
    rows = await _rows(st, [exam_id])
    return {"exam_id": exam_id, **_status(rows), "split": await _split(st, exam_id)}


async def _split(st: S.Store, exam_id: str) -> Dict[str, Any]:
    baza = set(await _baza_best(st, exam_id))
    disc = {S._s(r["judge_id"]) or f"g:{r['id']}" for r in await _rows(st, [exam_id])}
    return {"baza": len(baza - disc), "discord": len(disc - baza), "both": len(baza & disc)}


async def remove(st: S.Store, who: S.Who, exam_id: str) -> Dict[str, Any]:
    await S._managed_exam(st, who, exam_id)
    await st.database.execute(delete(_T).where(and_(_T.c.exam_id == exam_id, _T.c.source == R.SOURCE)))
    return {"exam_id": exam_id, **_status([])}


# ---------------------------------------------------------------------------
# Dla raportu, statystyk i kartoteki
# ---------------------------------------------------------------------------


async def report_attempts(st: S.Store, exam: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """Wyniki z Discorda jako podejścia raportu komisji (wycinek okręgu jak przy BAZA)."""
    rows = [r for r in await _rows(st, [exam["id"]]) if S._in_cut(r.get("province"), exam.get("cut_province"))]
    if not rows:
        return []
    invited: Dict[str, Set[str]] = {}
    for prov in {S._s(r.get("province")) for r in rows if r.get("judge_id") and r.get("province")}:
        try:
            invited[prov] = set(await S._invited_ids(st, exam, prov))
        except Exception:  # noqa: BLE001 - okręg spoza egzaminu: osoba liczy się jako dobrowolna
            invited[prov] = set()
    out = []
    for r in rows:
        jid = S._s(r.get("judge_id"))
        voluntary = not jid or jid not in invited.get(S._s(r.get("province")), set())
        out.append(R.as_attempt(r, name=r.get("display_name"), province=r.get("province"), voluntary=voluntary))
    return out


def _record_row(r: Mapping[str, Any]) -> Dict[str, Any]:
    """Wiersz w kształcie `exam_stats_service._attempts` (statystyki teczki, kartoteka)."""
    a = R.as_attempt(r, name=r.get("display_name"), province=r.get("province"), voluntary=False)
    score = {"points": a["points"], "max": a["max"], "percent": a["percent"], "passed": a["passed"], "questions": []}
    return {
        "id": a["attempt_id"], "exam_id": r["exam_id"], "judge_id": a["judge_id"], "judge_name": a["judge_name"],
        "province": r.get("province"), "attempt_no": 0, "status": "submitted", "finish_reason": None,
        "started_at": S._dt(a["started_at"]), "finished_at": S._dt(a["finished_at"]),
        "percent": a["percent"], "passed": a["passed"], "score": score, "points": a["points"], "max": a["max"],
        "real_s": a["real_s"], "away_s": None, "total_s": a["total_s"], "source": R.SOURCE, "discord": a["discord"],
    }


async def record_rows(st: S.Store, exam_ids: List[str], judge_id: Optional[str] = None) -> List[Dict[str, Any]]:
    """Wyniki z Discorda osób z listy (goście nie mają kartoteki ani statystyk sędziego)."""
    return [_record_row(r) for r in await _rows(st, exam_ids, judge_id) if r.get("judge_id")]
