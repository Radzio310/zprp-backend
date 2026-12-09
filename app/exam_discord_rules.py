"""
Wyniki egzaminu z Discorda - reguły bez bazy i sieci (09.12.2026).

Plik z bota egzaminacyjnego (xlsx): nagłówek opisowy (nazwa egzaminu, liczba pytań,
podsumowanie), potem wiersz kolumn „No., Name, Role, …, Result, Correct, Pool, …,
Start Time, Duration". Liczymy KOLUMNY EGZAMINU (Correct/Pool), nie quizy treningowe
(TotalCorrect/TotalPool). Wiersze MISSED, UPCOMING i OPEN pomijamy - kto nie pisał,
widać już w BAZA.

  - `parse_sheet`   bajty pliku -> nagłówek + wiersze z wynikiem (zdanie po polsku przy złym pliku),
  - `display_name`  „NOWAK Jan" -> „Jan Nowak" (gość nie ma nazwiska z listy okręgu),
  - `match_rows`    podgląd: pewne / do wyboru / gość, z podpowiedziami i wynikiem z BAZA obok,
  - `as_attempt`    wiersz z bazy -> podejście w kształcie listy komisji (źródło `discord`),
  - `source_split`  kto pisał gdzie: tylko BAZA, tylko Discord, oba.
"""

from __future__ import annotations

import datetime as _dt
import difflib
import io
import json
import re
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence

from app.person_names import _fold, names_match, person_name_key, split_name

SOURCE = "discord"
MAX_BYTES = 8 * 1024 * 1024
MAX_ROWS = 3000
#: Statusy bota, które nie są wynikiem (nie pisał / jeszcze nie pisze).
NOT_TAKEN = {"MISSED", "UPCOMING", "OPEN"}
LOCAL_TZ = "Europe/Warsaw"

#: Nagłówek kolumny (małe litery, bez spacji, kropek i znaków) -> pole.
_COLUMNS = {
    "name": "name", "nazwisko": "name", "imieinazwisko": "name", "nazwiskoiimie": "name", "osoba": "name",
    "role": "role", "rola": "role", "funkcja": "role",
    "result": "result", "wynik": "result", "status": "result",
    "correct": "correct", "poprawne": "correct", "poprawnych": "correct",
    "pool": "pool", "pytania": "pool", "pytan": "pool",
    "success": "success", "skutecznosc": "success",
    "presencetime": "presence", "micontime": "mic", "cameraontime": "camera",
    "starttime": "start", "start": "start", "poczatek": "start",
    "duration": "duration", "czas": "duration", "czastrwania": "duration",
    "slotname": "slot", "slot": "slot",
}


class DiscordSheetError(ValueError):
    """Pliku nie da się przyjąć - komunikat idzie wprost do komisji."""


def _head(value: Any) -> str:
    return re.sub(r"[^a-z]", "", _fold(value))


def _int(value: Any) -> Optional[int]:
    if value is None or value == "":
        return None
    try:
        return int(round(float(str(value).replace(",", ".").replace("%", "").strip())))
    except (TypeError, ValueError):
        return None


def _pct(value: Any) -> Optional[float]:
    if value is None or value == "":
        return None
    try:
        return round(float(str(value).replace(",", ".").replace("%", "").strip()), 2)
    except (TypeError, ValueError):
        return None


def parse_duration(value: Any) -> Optional[int]:
    """„27m44s", „1h02m03s", „44s", „00:27:44", liczba sekund -> sekundy."""
    if value is None or value == "":
        return None
    if isinstance(value, (int, float)):
        return int(value) if value >= 0 else None
    if isinstance(value, _dt.time):
        return value.hour * 3600 + value.minute * 60 + value.second
    if isinstance(value, _dt.timedelta):
        return int(value.total_seconds())
    text = str(value).strip().lower()
    if re.fullmatch(r"\d{1,2}:\d{2}(:\d{2})?", text):
        parts = [int(p) for p in text.split(":")]
        if len(parts) == 2:
            parts = [0] + parts
        return parts[0] * 3600 + parts[1] * 60 + parts[2]
    found = re.findall(r"(\d+)\s*(h|godz|m|min|s|sek)", text)
    if not found:
        return None
    mult = {"h": 3600, "godz": 3600, "m": 60, "min": 60, "s": 1, "sek": 1}
    return sum(int(n) * mult[u] for n, u in found)


def _local_to_utc(value: Any) -> Optional[_dt.datetime]:
    """Godzina z pliku (bez strefy, czas polski) -> UTC."""
    if value is None or value == "":
        return None
    if isinstance(value, _dt.datetime):
        moment = value
    else:
        try:
            moment = _dt.datetime.fromisoformat(str(value).strip().replace("Z", "+00:00"))
        except ValueError:
            return None
    if moment.tzinfo is None:
        from zoneinfo import ZoneInfo

        moment = moment.replace(tzinfo=ZoneInfo(LOCAL_TZ))
    return moment.astimezone(_dt.timezone.utc)


def display_name(raw: Any) -> str:
    """„ŁUSZCZYKIEWICZ Maksymilian" -> „Maksymilian Łuszczykiewicz". Nazwisko = człony WERSALIKAMI.
    Bez wersalików (albo same wersaliki) zostaje zapis z pliku."""
    text = re.sub(r"\s+", " ", str(raw or "")).strip()
    tokens = text.split(" ")
    upper = [t for t in tokens if len(t) > 1 and any(c.isalpha() for c in t) and t == t.upper()]
    rest = [t for t in tokens if t not in upper]
    if not upper or not rest:
        return text
    return " ".join(rest + ["-".join(p.capitalize() for p in t.split("-")) for t in upper])


def _meta_line(text: str, key: str) -> Optional[str]:
    m = re.search(rf"{key}\s*:\s*(.+?)(?:\s{{2,}}|\s+—|\s+\||$)", text, re.IGNORECASE)
    return m.group(1).strip() if m else None


def parse_sheet(data: bytes, filename: str = "") -> Dict[str, Any]:
    """Bajty xlsx -> {exam, question_count, generated, rows: [...], skipped: {missed, unfinished, empty}}."""
    if not data:
        raise DiscordSheetError("Plik jest pusty.")
    if len(data) > MAX_BYTES:
        raise DiscordSheetError("Plik jest za duży (limit 8 MB) - to na pewno eksport z bota egzaminacyjnego?")
    if not data.startswith(b"PK"):
        raise DiscordSheetError("To nie jest plik Excela (.xlsx). Pobierz z Discorda eksport wyników egzaminu i wczytaj go jeszcze raz.")
    try:
        import warnings

        from openpyxl import load_workbook

        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            wb = load_workbook(io.BytesIO(data), data_only=True, read_only=True)
    except Exception as error:  # noqa: BLE001 - uszkodzony plik to zdanie dla komisji, nie ślad stosu
        raise DiscordSheetError("Nie da się otworzyć tego pliku Excela - zapisz go ponownie jako .xlsx i spróbuj jeszcze raz.") from error

    for ws in wb.worksheets:
        top: List[str] = []
        cols: Dict[str, int] = {}
        out: List[Dict[str, Any]] = []
        skipped = {"missed": 0, "unfinished": 0, "empty": 0}
        for idx, row in enumerate(ws.iter_rows(values_only=True), start=1):
            if idx > MAX_ROWS + 20:
                break
            cells = list(row or [])
            if not cols:
                heads = {_head(c): i for i, c in enumerate(cells) if c not in (None, "")}
                found = {_COLUMNS[h]: i for h, i in heads.items() if h in _COLUMNS}
                if {"name", "correct", "pool"} <= set(found):
                    cols = found
                else:
                    top.extend(str(c) for c in cells if c not in (None, ""))
                continue

            def cell(key: str) -> Any:
                i = cols.get(key)
                return cells[i] if i is not None and i < len(cells) else None

            name = re.sub(r"\s+", " ", str(cell("name") or "")).strip()
            if not name:
                continue
            result = str(cell("result") or "").strip().upper()
            if result in NOT_TAKEN:
                skipped["missed" if result == "MISSED" else "unfinished"] += 1
                continue
            correct, pool = _int(cell("correct")), _int(cell("pool"))
            if correct is None or not pool or pool <= 0 or correct < 0 or correct > pool:
                skipped["empty"] += 1
                continue
            started = _local_to_utc(cell("start"))
            out.append({
                "row": idx, "source_name": name, "display_name": display_name(name),
                "name_key": person_name_key(name),
                "role": (str(cell("role")).strip() or None) if cell("role") else None,
                "correct": correct, "pool": pool, "percent": round(correct / pool * 100, 2),
                "source_result": result or None,
                "started_at": started.isoformat() if started else None,
                "duration_s": parse_duration(cell("duration")),
                "presence": _pct(cell("presence")), "mic": _pct(cell("mic")), "camera": _pct(cell("camera")),
                "slot": (str(cell("slot")).strip() or None) if cell("slot") else None,
            })
        if not cols:
            continue
        head = "  ".join(top)  # dwie spacje = granica komórki dla `_meta_line`
        exam = _meta_line(head, "Exam") or ws.title
        return {
            "sheet": ws.title, "exam": exam.strip(), "description": _meta_line(head, "description"),
            "question_count": _int((re.search(r"question_count\s*:\s*(\d+)", head) or [None, None])[1]), "generated": _meta_line(head, "Generated"),
            "filename": filename or None, "rows": [r for r in out if r["name_key"]], "skipped": skipped,
        }
    raise DiscordSheetError("Nie widzę w pliku kolumn z wynikami (Name, Correct, Pool). "
                            "Wczytaj eksport wyników egzaminu z bota na Discordzie.")


# ---------------------------------------------------------------------------
# Dopasowanie do listy okręgu
# ---------------------------------------------------------------------------


def _person(j: Mapping[str, Any]) -> Dict[str, Any]:
    return {"judge_id": str(j.get("judge_id")), "name": str(j.get("full_name") or j.get("name") or j.get("judge_id")),
            "photo": j.get("photo_url") or None}


def _similar(a: str, b: str) -> float:
    return difflib.SequenceMatcher(None, a, b).ratio()


def candidates_for(name: str, judges: Sequence[Mapping[str, Any]], *, limit: int = 4) -> List[Dict[str, Any]]:
    """Podpowiedzi dla nazwiska bez pewnego dopasowania: to samo nazwisko albo zapis bardzo podobny
    (literówka, brak ogonka). Najpierw najbliższe."""
    key = person_name_key(name)
    parts = set(split_name(name)[0])
    scored = []
    for j in judges:
        other = str(j.get("full_name") or "")
        okey = person_name_key(other)
        if not okey:
            continue
        ratio = _similar(key, okey)
        shared = parts & set(split_name(other)[0])
        if ratio >= 0.78 or (shared and ratio >= 0.5):
            scored.append((ratio + (0.2 if shared else 0), _person(j)))
    scored.sort(key=lambda s: -s[0])
    return [p for _, p in scored[:limit]]


def match_rows(
    rows: Sequence[Mapping[str, Any]],
    judges: Sequence[Mapping[str, Any]],
    *,
    pass_percent: float,
    previous: Optional[Mapping[str, Optional[str]]] = None,
    baza_best: Optional[Mapping[str, Mapping[str, Any]]] = None,
) -> List[Dict[str, Any]]:
    """Wiersze podglądu. `status`: sure (jedna osoba z listy), choose (komisja wybiera), guest (brak na liście).

    `previous` = decyzje z poprzedniego importu tego egzaminu (klucz nazwiska -> numer albo None = gość):
    ponowny import nie każe wybierać drugi raz. `baza_best` = najlepszy wynik osoby w BAZA - podgląd
    pokazuje od razu, że ktoś pisał w obu miejscach."""
    previous = previous or {}
    baza_best = baza_best or {}
    by_id = {str(j.get("judge_id")): j for j in judges}
    by_key: Dict[str, List[Mapping[str, Any]]] = {}
    for j in judges:
        by_key.setdefault(person_name_key(j.get("full_name")), []).append(j)

    out: List[Dict[str, Any]] = []
    for r in rows:
        item = {k: r.get(k) for k in ("row", "source_name", "display_name", "name_key", "role", "correct", "pool", "percent",
                                     "source_result", "started_at", "duration_s", "presence", "mic", "camera")}
        item["passed"] = float(r["percent"]) >= float(pass_percent)
        item["judge"], item["candidates"], item["reason"] = None, [], None
        key = r["name_key"]
        if key in previous and (previous[key] is None or previous[key] in by_id):
            jid = previous[key]
            item["status"] = "sure" if jid else "guest"
            item["judge"] = _person(by_id[jid]) if jid else None
            item["reason"] = "jak przy poprzednim imporcie"
        else:
            exact = by_key.get(key) or []
            loose = exact or [j for j in judges if names_match(r["source_name"], j.get("full_name"))]
            if len(loose) == 1:
                item["status"], item["judge"] = "sure", _person(loose[0])
                item["reason"] = "to samo nazwisko i imię" if exact else "zgodne człony nazwiska"
            elif len(loose) > 1:
                item["status"], item["candidates"] = "choose", [_person(j) for j in loose]
                item["reason"] = "kilka osób o tym nazwisku i imieniu"
            else:
                item["candidates"] = candidates_for(r["source_name"], judges)
                item["status"] = "choose" if item["candidates"] else "guest"
                item["reason"] = "podobny zapis na liście okręgu" if item["candidates"] else "brak na liście okręgu"
        jid = (item["judge"] or {}).get("judge_id")
        b = baza_best.get(jid) if jid else None
        item["baza"] = {"percent": b.get("percent"), "passed": b.get("passed")} if b else None
        out.append(item)

    # Dwa wiersze pliku na jedną osobę z listy: drugi do rozstrzygnięcia (komisja widzi oba).
    seen: Dict[str, int] = {}
    for i, item in enumerate(out):
        jid = (item["judge"] or {}).get("judge_id")
        if not jid or item["status"] != "sure":
            continue
        if jid in seen:
            for k in (seen[jid], i):
                other = out[k]
                if other["judge"] and other["judge"] not in other["candidates"]:
                    other["candidates"] = [other["judge"]] + other["candidates"]
                other["status"], other["reason"] = "choose", "dwa wiersze pliku pasują do tej samej osoby"
        else:
            seen[jid] = i
    out.sort(key=lambda x: ({"choose": 0, "guest": 1, "sure": 2}[x["status"]], -float(x["percent"]), x["display_name"]))
    return out


def counts(items: Iterable[Mapping[str, Any]]) -> Dict[str, int]:
    out = {"sure": 0, "choose": 0, "guest": 0, "both": 0, "passed": 0, "total": 0}
    for it in items:
        out[it["status"]] += 1
        out["total"] += 1
        out["passed"] += 1 if it.get("passed") else 0
        out["both"] += 1 if it.get("baza") else 0
    return out


def clean_decisions(raw: Any) -> Dict[int, Optional[str]]:
    """{"<nr wiersza>": "<numer sędziego>" | null (gość)} -> {wiersz: numer|None}. Zły kształt = zdanie."""
    if raw in (None, ""):
        return {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw)
        except ValueError as error:
            raise DiscordSheetError("Decyzje importu mają zły format - odśwież podgląd i zatwierdź jeszcze raz.") from error
    if not isinstance(raw, Mapping):
        raise DiscordSheetError("Decyzje importu mają zły format - odśwież podgląd i zatwierdź jeszcze raz.")
    out: Dict[int, Optional[str]] = {}
    for k, v in raw.items():
        try:
            row = int(k)
        except (TypeError, ValueError):
            continue
        out[row] = None if v in (None, "", "guest") else str(v).strip()
    return out


# ---------------------------------------------------------------------------
# Wynik z bazy -> podejście w raporcie, kto pisał gdzie
# ---------------------------------------------------------------------------


def guest_id(row_id: str) -> str:
    return f"guest:{row_id}"


def as_attempt(r: Mapping[str, Any], *, name: Optional[str], province: Any, voluntary: bool) -> Dict[str, Any]:
    """Wiersz `exam_external_results` -> podejście w kształcie `exam_service.attempts_list`.
    Numer podejścia 1: przy równym wyniku wygrywa BAZA (jej podejścia idą pierwsze)."""
    started = r.get("started_at")
    if isinstance(started, str):
        started = _dt.datetime.fromisoformat(started)
    if started is not None and started.tzinfo is None:
        started = started.replace(tzinfo=_dt.timezone.utc)
    dur = r.get("duration_s")
    finished = started + _dt.timedelta(seconds=int(dur)) if started is not None and dur is not None else started
    meta = r.get("meta") if isinstance(r.get("meta"), Mapping) else json.loads(r.get("meta_json") or "{}")
    jid = r.get("judge_id")
    return {
        "source": SOURCE, "guest": not jid, "voluntary": bool(voluntary),
        "attempt_id": f"{SOURCE}:{r['id']}", "judge_id": str(jid) if jid else guest_id(str(r["id"])),
        "judge_name": name or r.get("display_name"), "province": province, "attempt_no": 1, "status": "submitted",
        "started_at": started.isoformat() if started else None, "finished_at": finished.isoformat() if finished else None,
        "real_s": float(dur) if dur is not None else None, "away_s": None, "total_s": float(dur) if dur is not None else None,
        "points": int(r["correct"]), "max": int(r["pool"]), "percent": float(r["percent"]), "passed": bool(r["passed"]),
        "integrity": None,
        "discord": {"name": r.get("source_name"), "role": r.get("role"), "presence": meta.get("presence"),
                    "mic": meta.get("mic"), "camera": meta.get("camera"), "source_result": meta.get("source_result")},
    }


def _finished(a: Mapping[str, Any]) -> bool:
    return a.get("status") in ("submitted", "expired") and a.get("percent") is not None


def source_split(attempts: Iterable[Mapping[str, Any]]) -> Dict[str, Any]:
    """Osoby z zakończonym wynikiem: tylko w BAZA, tylko na Discordzie, w obu miejscach; plus goście."""
    per: Dict[str, set] = {}
    guests = set()
    for a in attempts:
        if not _finished(a):
            continue
        jid = str(a.get("judge_id"))
        per.setdefault(jid, set()).add(a.get("source") or "baza")
        if a.get("guest"):
            guests.add(jid)
    split = {"baza": 0, "discord": 0, "both": 0}
    for srcs in per.values():
        split["both" if len(srcs) > 1 else next(iter(srcs))] += 1
    split["guests"] = len(guests)
    split["any_discord"] = split["discord"] + split["both"]
    return split


def annotate_sources(ranking: List[Dict[str, Any]], attempts: Iterable[Mapping[str, Any]]) -> None:
    """Wiersz rankingu dostaje `sources` (gdzie osoba pisała), `source` (który wynik się liczy)
    i `by_source` (najlepszy wynik z każdego miejsca) - znacznik BAZA / Discord / oba."""
    best: Dict[str, Dict[str, Dict[str, Any]]] = {}
    for a in attempts:
        if not _finished(a):
            continue
        jid, src = str(a.get("judge_id")), a.get("source") or "baza"
        cur = best.setdefault(jid, {}).get(src)
        if cur is None or float(a["percent"]) > float(cur["percent"]):
            best[jid][src] = {"percent": float(a["percent"]), "passed": bool(a.get("passed")), "points": a.get("points"),
                              "max": a.get("max"), "attempt_id": a.get("attempt_id")}
    for row in ranking:
        per = best.get(str(row.get("judge_id"))) or {}
        row["source"] = row.get("source") or "baza"
        row["sources"] = [s for s in ("baza", SOURCE) if s in per]
        row["by_source"] = per
