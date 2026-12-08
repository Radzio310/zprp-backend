"""Wideoteka w parze i lekcje (runda 2, 06.12.2026): czyste reguły bez bazy i sieci.

- porównanie z partnerem: wynik każdej osoby per klip (z dziennika rozwiązań) i jej odpowiedzi; cudze odpowiedzi
  widać dopiero, gdy patrzący sam rozwiązał ten klip (decyzja właściciela 06.12.2026),
- lekcja na dziś: klipy wybrane ręcznie (lasso) albo „lekcja dnia” z tematów o najniższej skuteczności,
- stan połączenia pary: sam stan i czas sprawdzenia, bez nazwy konta.
"""

from __future__ import annotations

import json
import random
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from app import mentor_vl_rules as VR

LESSON_MAX = 30
DAILY_SIZE = 7
TITLE_MAX = 80
MSG_LESSON_CLIPS = "Lekcja potrzebuje od 1 do 30 klipów."
MSG_LESSON_NOT_FOUND = "Nie ma takiej lekcji."
MSG_DAILY_EMPTY = "Nie ma już klipów do rozwiązania - lekcja dnia nie ma z czego wybrać."
MSG_DAILY_TOPICS = "W wybranych tematach nie ma klipów do rozwiązania - wybierz inne."
#: Dozwolone długości lekcji dnia (okno wyboru: 5, 7 albo 10 klipów).
DAILY_SIZES = (5, 7, 10)
# Własna liczba klipów w oknie lekcji (09.12.2026): 1-30, jak lekcja z zaznaczonych klipów.
DAILY_MAX = 30
#: Tematy, które rozpoznaje serwer (etykiety z `mentor_vl_rules.TOPICS`).
TOPIC_LABELS = tuple(dict.fromkeys(label for _k, label in VR.TOPICS))


class PairRuleError(Exception):
    def __init__(self, status: int, code: str, message: str) -> None:
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def _i(v: Any) -> Optional[int]:
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def chosen_from_view(view: Mapping[str, Any]) -> Optional[Dict[str, Any]]:
    """Z widoku rozwiązanego klipu: teksty zaznaczonych odpowiedzi i wynik. None, gdy klip nie jest rozwiązany."""
    results = view.get("results") or []
    chosen = [str(r.get("text") or "")[:600] for r in results if isinstance(r, Mapping) and r.get("chosen")]
    if not results or not chosen:
        return None
    score = view.get("score") or {}
    return {"chosen": chosen, "hits": _i(score.get("right")), "marks": _i(score.get("total"))}


def _result(hits: Any, marks: Any) -> Optional[Dict[str, Any]]:
    h, m = _i(hits), _i(marks)
    if m is None or m <= 0 or h is None:
        return {"right": h, "total": m, "grade": None}
    grade = "full" if h >= m else ("partial" if h > 0 else "miss")
    return {"right": h, "total": m, "grade": grade}


def compare(viewer: str, people: Sequence[str], activity: Iterable[Mapping[str, Any]],
            answers: Iterable[Mapping[str, Any]], cache: Mapping[int, Mapping[str, Any]]) -> Dict[str, Any]:
    """Klipy rozwiązane przez kogokolwiek z `people`: `{items:[{clip_id, clip_code, by:{judge:{right,total,grade,
    chosen?}}, same?}], totals:{judge:{solved, full}}, both, differ}`. `chosen` cudzej osoby tylko przy klipach,
    które patrzący sam rozwiązał. `same`: obie (pierwsze dwie) osoby mają ocenę i jest ona ta sama."""
    people = [str(p) for p in people]
    by_clip: Dict[int, Dict[str, Dict[str, Any]]] = {}
    for a in activity:
        j, cid = str(a.get("judge_id")), _i(a.get("clip_id"))
        if j not in people or cid is None:
            continue
        by_clip.setdefault(cid, {})[j] = _result(a.get("hits"), a.get("marks")) or {}
    picked: Dict[Tuple[str, int], List[str]] = {}
    for a in answers:
        j, cid = str(a.get("judge_id")), _i(a.get("clip_id"))
        if j in people and cid is not None:
            picked[(j, cid)] = VR.json_list(a.get("chosen"))
            if j not in by_clip.get(cid, {}):
                by_clip.setdefault(cid, {})[j] = _result(a.get("hits"), a.get("marks")) or {}
    items = []
    totals = {p: {"solved": 0, "full": 0} for p in people}
    both = differ = 0
    for cid in sorted(by_clip, reverse=True):
        row = by_clip[cid]
        mine = viewer in row
        out_by: Dict[str, Any] = {}
        for j, res in row.items():
            entry = dict(res)
            if (j == viewer or mine) and (j, cid) in picked:
                entry["chosen"] = picked[(j, cid)]
            out_by[j] = entry
            totals[j]["solved"] += 1
            totals[j]["full"] += 1 if res.get("grade") == "full" else 0
        pair = [row.get(p) for p in people[:2]]
        same = None
        if all(pair) and len(people) >= 2:
            both += 1
            same = pair[0].get("grade") == pair[1].get("grade")
            differ += 0 if same else 1
        c = cache.get(cid) or {}
        items.append({"clip_id": cid, "clip_code": c.get("clip_code"), "by": out_by, "same": same})
    return {"items": items, "totals": totals, "both": both, "differ": differ}


# --- Lekcje ---


def check_lesson(clips: Any, title: Any) -> Tuple[List[Dict[str, Any]], str]:
    """Lista {clip_id, clip_code} bez powtórek, 1-30; tytuł przycięty (pusty = domyślny)."""
    out: List[Dict[str, Any]] = []
    seen = set()
    for c in clips or []:
        cid = _i((c or {}).get("clip_id")) if isinstance(c, Mapping) else _i(c)
        if cid is None or cid <= 0 or cid in seen:
            continue
        seen.add(cid)
        code = str((c or {}).get("clip_code") or "")[:40] if isinstance(c, Mapping) else ""
        out.append({"clip_id": cid, "clip_code": code or None})
    if not 1 <= len(out) <= LESSON_MAX:
        raise PairRuleError(422, "VL_LESSON_CLIPS", MSG_LESSON_CLIPS)
    t = " ".join(str(title or "").split())[:TITLE_MAX]
    return out, t


def topic_accuracy(solved: Iterable[Mapping[str, Any]], cache: Mapping[int, Mapping[str, Any]]) -> Dict[str, float]:
    """Skuteczność per temat (z odpowiedzi klipu) z dziennika rozwiązań osoby: trafienia / zaznaczenia."""
    hits: Dict[str, int] = {}
    marks: Dict[str, int] = {}
    for s in solved:
        cid, h, m = _i(s.get("clip_id")), _i(s.get("hits")), _i(s.get("marks"))
        c = cache.get(cid) if cid is not None else None
        if not c or not m:
            continue
        for t in VR.topics(VR.json_list(c.get("options")), c.get("question")):
            hits[t] = hits.get(t, 0) + (h or 0)
            marks[t] = marks.get(t, 0) + m
    return {t: hits[t] / marks[t] for t in marks if marks[t]}


def daily_args(topics: Any, size: Any) -> Tuple[List[str], int]:
    """Wybór z okna lekcji dnia: znane tematy (bez powtórek, najwyżej 12) i długość 1-30 (spoza = 7)."""
    chosen = [t for t in dict.fromkeys(str(x) for x in (topics or []) if isinstance(x, str)) if t in TOPIC_LABELS][:12]
    n = size if isinstance(size, int) and not isinstance(size, bool) and 1 <= size <= DAILY_MAX else DAILY_SIZE
    return chosen, n


def weakest(accuracy: Mapping[str, float], k: int = 3) -> List[str]:
    """Najsłabsze tematy (najniższa skuteczność; przy remisie kolejność listy tematów)."""
    order = {t: i for i, t in enumerate(TOPIC_LABELS)}
    return sorted((t for t in accuracy if t in order), key=lambda t: (accuracy[t], order[t]))[:k]


def pick_daily(todo: Sequence[Mapping[str, Any]], cache: Mapping[int, Mapping[str, Any]],
               accuracy: Mapping[str, float], size: int = DAILY_SIZE,
               topics: Sequence[str] = (), draw: Optional[random.Random] = None) -> Tuple[List[Dict[str, Any]], List[str]]:
    """Lekcja dnia: klipy „Do rozwiązania” z tematów o najniższej skuteczności (nieznany temat = 0,6), reszta po
    kolejności listy. `topics` zawęża do klipów z tych tematów (wtedy kolejność także od najsłabszego).
    Zwraca klipy i do trzech tematów do tytułu (najsłabsze albo wybrane). `draw` (09.12.2026, „Losuj klipy”):
    losowe klipy zamiast od najsłabszego, bez tematów w tytule."""
    want = set(topics)
    scored = []
    for idx, r in enumerate(todo):
        cid = _i(r.get("clip_id"))
        if cid is None:
            continue
        c = cache.get(cid) or {}
        ts = VR.topics(VR.json_list(c.get("options")), c.get("question"))
        if want and not want.intersection(ts):
            continue
        if want:
            ts = [t for t in ts if t in want]
        weak = max((1 - accuracy.get(t, 0.6) for t in ts), default=0.3)
        scored.append((-weak, idx, cid, r.get("clip_code") or c.get("clip_code"), ts))
    if not scored:
        if want:
            raise PairRuleError(409, "VL_DAILY_TOPICS", MSG_DAILY_TOPICS)
        raise PairRuleError(409, "VL_DAILY_EMPTY", MSG_DAILY_EMPTY)
    if draw is not None:
        chosen = draw.sample(scored, min(size, len(scored)))
        return [{"clip_id": cid, "clip_code": code} for _w, _i2, cid, code, _ts in chosen], []
    scored.sort()
    chosen = scored[:size]
    weak_topics: List[str] = []
    for _w, _i2, _cid, _code, ts in chosen:
        for t in sorted(ts, key=lambda t: accuracy.get(t, 0.6)):
            if t not in weak_topics:
                weak_topics.append(t)
    weak_topics.sort(key=lambda t: accuracy.get(t, 0.6))
    return [{"clip_id": cid, "clip_code": code} for _w, _i2, cid, code, _ts in chosen], weak_topics[:3]


def lesson_out(row: Mapping[str, Any], solved_ids: Iterable[int], iso) -> Dict[str, Any]:
    raw = row.get("clips")
    try:
        clips = json.loads(raw) if isinstance(raw, str) else list(raw or [])
    except ValueError:
        clips = []
    done = {int(i) for i in solved_ids}
    items = [{**c, "done": int(c["clip_id"]) in done} for c in clips if isinstance(c, Mapping) and _i(c.get("clip_id"))]
    left = [c for c in items if not c["done"]]
    return {"id": row["id"], "title": row["title"], "kind": row["kind"], "clips": items,
            "done": len(items) - len(left), "total": len(items), "next_clip_id": left[0]["clip_id"] if left else None,
            "created_at": iso(row.get("created_at")), "finished_at": iso(row.get("finished_at"))}


def lessons_json(clips: List[Dict[str, Any]]) -> str:
    return json.dumps(clips, ensure_ascii=False)


# --- Połączenie pary ---


def connection_person(judge_id: str, person: Mapping[str, Any], row: Optional[Mapping[str, Any]], role: str,
                      viewer: str, iso) -> Dict[str, Any]:
    """Sam stan konta Bastionu osoby z pary: bez nazwy konta Discord i bez kodów błędów (decyzja 06.12.2026)."""
    status = (row or {}).get("status") or "unconfigured"
    if status == "revoked":
        status = "unconfigured"
    elif status not in ("ready", "reauth_required", "unconfigured", "checking", "unavailable"):
        status = "unconfigured"
    return {"judge_id": judge_id, "name": person.get("full_name") or f"Sędzia {judge_id}", "photo_url": person.get("photo_url"),
            "role": role, "me": judge_id == viewer, "status": status,
            "last_validated_at": iso((row or {}).get("last_validated_at"))}
