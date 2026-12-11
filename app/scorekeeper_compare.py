"""ProEl | Scorekeeper mode - porównanie przebiegu prowadzonego w ProElu z relacją EHF.

Czyste reguły, bez bazy i sieci: wejście to zdarzenia protokołu ProEla (kształt
`ProtocolEvent` z aplikacji BAZA) i oś zdarzeń z `event_ticker.parse`.

Zasady (decyzje właściciela 11.12.2026):
- od razu sygnalizujemy tylko PEWNE błędy: zły numer, zła drużyna, kara dla innej osoby,
- brak albo nadmiar zdarzenia i różnicę wyniku dopiero po ok. 2 minutach (EHF się spóźnia),
- nigdy fałszywe „zgodne": bez świeżych danych EHF plakietka mówi „brak danych".

Czas: ProEl liczy `time` w ms od początku meczu (II połowa zaczyna się od 30:00),
EHF podaje `when` też od początku meczu - ta sama oś. Różnicę zegarów (sędzia
puścił zegar kilka sekund później) szacujemy z par pewnych i odejmujemy.
"""
from __future__ import annotations

from statistics import median
from typing import Any, Dict, Iterable, List, Optional, Tuple

from app.zprp_public.proel_live_rules import _drop_removed

GRACE_SEC = 120          # brak/nadmiar zdarzenia sygnalizujemy dopiero po tylu sekundach
EHF_LAG_SEC = 45         # tyle EHF zwykle jest za zegarem meczu
STALE_SEC = 180          # relacja EHF bez nowych danych dłużej = „brak danych EHF"
PAIR_WINDOW = 75         # okno parowania zdarzeń o tym samym numerze
WRONG_WINDOW = 40        # okno, w którym inna liczba / inna drużyna to błąd, a nie dwa różne zdarzenia
OFFSET_WINDOW = 240      # okno do szacowania przesunięcia zegara

KINDS_PL = {"goal": "bramka", "seven_miss": "niewykorzystany karny", "yellow": "upomnienie",
            "two_min": "2 minuty", "red": "dyskwalifikacja", "timeout": "czas drużyny"}
CERTAIN = ("wrong_number", "wrong_side")
SHOOTOUT_PERIODS = ("PS", "P", "SO", "7M")

_OURS = {"goal": "goal", "penaltyKickScored": "goal", "penaltyKickMissed": "seven_miss", "warning": "yellow",
         "penalty1": "two_min", "penalty2": "two_min", "penalty3": "two_min", "penaltyExtra": "two_min",
         "disqualification": "red", "disqualificationBlue": "red", "teamTime": "timeout"}
_EHF = {"goal": "goal", "two_min": "two_min", "yellow": "yellow", "red": "red", "blue": "red", "timeout": "timeout"}


def mmss(sec: Optional[float]) -> Optional[str]:
    if sec is None:
        return None
    s = max(0, int(round(sec)))
    return f"{s // 60:02d}:{s % 60:02d}"


def norm_number(v: Any) -> Optional[str]:
    """Numer zawodniczki jako tekst bez zer wiodących; osoba towarzysząca jako litera."""
    if v is None:
        return None
    text = str(v).strip().upper()
    if not text:
        return None
    if text.isdigit():
        return str(int(text))
    return text


def _is_official(num: Optional[str]) -> bool:
    return bool(num) and not num.isdigit()


def ours_items(events: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Zdarzenia ProEla -> pozycje do porównania (bez serii rzutów karnych).

    Cofnięte bramki zdejmujemy tą samą regułą co protokół PDF i portal (`_drop_removed`).
    `ref` to indeks zdarzenia w protokole ProEla - aplikacja przewija do niego z porównania.
    """
    src = [e for e in (events or []) if isinstance(e, dict)]
    index = {id(e): i for i, e in enumerate(src)}
    out: List[Dict[str, Any]] = []
    for e in _drop_removed(src):
        if e.get("shootout"):
            continue
        side = {"host": "home", "guest": "away"}.get(str(e.get("team") or ""))
        kind = _OURS.get(str(e.get("type")))
        if not side or not kind:
            continue
        try:
            sec = float(e.get("time") or 0) / 1000.0
        except (TypeError, ValueError):
            continue
        out.append({"kind": kind, "side": side, "num": None if kind == "timeout" else norm_number(e.get("player")),
                    "sec": sec, "ref": index.get(id(e))})
    return out


def ehf_items(ticker: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for e in (ticker or {}).get("events") or []:
        if str(e.get("period") or "").upper() in SHOOTOUT_PERIODS:
            continue
        typ, side = e.get("type"), e.get("side")
        if side not in ("home", "away"):
            continue
        kind = _EHF.get(str(typ))
        if typ in ("save", "post", "miss", "block") and e.get("seven_m"):
            kind = "seven_miss"
        if not kind:
            continue
        p = e.get("player") or {}
        num = None if kind == "timeout" else norm_number(p.get("number") if p.get("number") is not None else p.get("letter"))
        out.append({"kind": kind, "side": side, "num": num, "sec": float(e.get("sec") or 0),
                    "name": p.get("name"), "ref": e.get("id")})
    # EHF przy dyskwalifikacji z opisem bywa dwiema akcjami (RC + BC) w tej samej sekundzie.
    dedup: List[Dict[str, Any]] = []
    for x in out:
        if x["kind"] == "red" and any(d["kind"] == "red" and d["side"] == x["side"] and d["num"] == x["num"]
                                      and abs(d["sec"] - x["sec"]) <= 5 for d in dedup):
            continue
        dedup.append(x)
    return dedup


def _same_person(a: Optional[str], b: Optional[str]) -> bool:
    if a == b:
        return True
    # ProEl bywa zapisany jako „Tr"/„Os" zamiast litery - osoba towarzysząca pasuje do każdej litery.
    return _is_official(a) and _is_official(b) and (len(a or "") > 1 or len(b or "") > 1)


def estimate_offset(ours: List[Dict[str, Any]], ehf: List[Dict[str, Any]]) -> float:
    """O ile sekund zegar prowadzącego jest przed zegarem EHF (mediana par pewnych)."""
    diffs: List[float] = []
    used = set()
    for o in ours:
        best, best_d = None, None
        for j, x in enumerate(ehf):
            if j in used or x["kind"] != o["kind"] or x["side"] != o["side"] or not _same_person(o["num"], x["num"]):
                continue
            d = o["sec"] - x["sec"]
            if abs(d) <= OFFSET_WINDOW and (best_d is None or abs(d) < abs(best_d)):
                best, best_d = j, d
        if best is not None:
            used.add(best)
            diffs.append(best_d)
    if len(diffs) < 3:
        return 0.0
    off = median(diffs)
    return float(round(off)) if abs(off) >= 3 else 0.0


def _pair(ours: List[Dict[str, Any]], ehf: List[Dict[str, Any]], rows: List[Dict[str, Any]], window: float,
          match_fn, status: str) -> None:
    for o in ours:
        if o.get("_m"):
            continue
        best, best_d = None, None
        for x in ehf:
            if x.get("_m") or x["kind"] != o["kind"] or not match_fn(o, x):
                continue
            d = abs(o["adj"] - x["sec"])
            if d <= window and (best_d is None or d < best_d):
                best, best_d = x, d
        if best is not None:
            o["_m"] = best["_m"] = True
            rows.append({"kind": o["kind"], "side": best["side"], "status": status, "sec": best["sec"], "ours": o, "ehf": best})


def compare(events: Iterable[Dict[str, Any]], ticker: Dict[str, Any], *, now_ts: Optional[float] = None,
            ehf_updated_ts: Optional[float] = None, our_clock_ms: Optional[float] = None,
            finished: bool = False, offset_sec: Optional[float] = None) -> Dict[str, Any]:
    """Pełne porównanie. `now_ts`/`ehf_updated_ts` to znaczniki czasu (s), potrzebne do „brak danych"."""
    ours = ours_items(events)
    ehf = ehf_items(ticker)
    ehf_state = (ticker or {}).get("state") or "scheduled"
    off = estimate_offset(ours, ehf) if offset_sec is None else float(offset_sec)
    for o in ours:
        o["adj"] = o["sec"] - off

    rows: List[Dict[str, Any]] = []
    _pair(ours, ehf, rows, PAIR_WINDOW, lambda o, x: x["side"] == o["side"] and _same_person(o["num"], x["num"]), "ok")
    _pair(ours, ehf, rows, WRONG_WINDOW, lambda o, x: x["side"] == o["side"] and o["kind"] != "timeout", "wrong_number")
    _pair(ours, ehf, rows, WRONG_WINDOW, lambda o, x: x["side"] != o["side"], "wrong_side")

    ehf_events = (ticker or {}).get("events") or []
    ehf_horizon = max([float(e.get("sec") or 0) for e in ehf_events] or [0.0])
    our_horizon = max([o["adj"] for o in ours] + [((our_clock_ms or 0) / 1000.0) - off, 0.0])
    settled_all = finished and ehf_state == "finished"

    for o in ours:
        if not o.get("_m"):
            pending = not settled_all and o["adj"] > ehf_horizon - GRACE_SEC + EHF_LAG_SEC
            rows.append({"kind": o["kind"], "side": o["side"], "status": "pending" if pending else "extra",
                         "sec": o["adj"], "ours": o, "ehf": None})
    for x in ehf:
        if not x.get("_m"):
            pending = not settled_all and x["sec"] > our_horizon - GRACE_SEC
            rows.append({"kind": x["kind"], "side": x["side"], "status": "pending" if pending else "missing",
                         "sec": x["sec"], "ours": None, "ehf": x})
    rows.sort(key=lambda r: (r["sec"], 0 if r["ours"] else 1))

    counts = {k: 0 for k in ("ok", "wrong_number", "wrong_side", "extra", "missing", "pending")}
    for r in rows:
        counts[r["status"]] += 1
    settled = sum(v for k, v in counts.items() if k != "pending")
    pct = round(100 * counts["ok"] / settled) if settled else None

    # Wynik: porównujemy liczbę bramek do chwili, którą obie strony już na pewno opisały.
    cut = None if settled_all else min(ehf_horizon, our_horizon) - GRACE_SEC
    def goals(items: List[Dict[str, Any]], key: str) -> Dict[str, int]:
        return {s: sum(1 for i in items if i["kind"] == "goal" and i["side"] == s and (cut is None or i[key] <= cut))
                for s in ("home", "away")}
    score_ours, score_ehf = goals(ours, "adj"), goals(ehf, "sec")
    score_ok = score_ours == score_ehf
    score_checked = cut is None or cut > 0

    stale = None
    if ehf_state == "live" and now_ts and ehf_updated_ts and now_ts - ehf_updated_ts > STALE_SEC:
        stale = int((now_ts - ehf_updated_ts) // 60)
    if not ehf_events:
        level = "nodata"
    elif stale is not None:
        level = "nodata"
    elif counts["wrong_number"] or counts["wrong_side"]:
        level = "error"
    elif counts["extra"] or counts["missing"] or (score_checked and not score_ok):
        level = "warn"
    else:
        level = "ok"

    first = next((r for r in rows if r["status"] not in ("ok", "pending")), None)
    return {
        "level": level,
        "pct": pct,
        "counts": counts,
        "settled": settled,
        "offset_sec": off,
        "stale_min": stale,
        "ehf_state": ehf_state,
        "ehf_horizon": mmss(ehf_horizon) if ehf_events else None,
        "score": {"ours": score_ours, "ehf": score_ehf, "ok": score_ok, "checked": score_checked,
                  "at": None if cut is None else mmss(max(cut, 0))},
        "first_divergence": _row_out(first) if first else None,
        "rows": [_row_out(r) for r in rows],
        "final": settled_all,
    }


def _row_out(r: Dict[str, Any]) -> Dict[str, Any]:
    o, x = r["ours"], r["ehf"]
    return {
        "kind": r["kind"], "side": r["side"], "status": r["status"], "t": mmss(r["sec"]),
        "ours": {"num": o["num"], "t": mmss(o["sec"]), "side": o["side"], "ref": o["ref"]} if o else None,
        "ehf": {"num": x["num"], "t": mmss(x["sec"]), "side": x["side"], "name": x.get("name")} if x else None,
    }


def badge(result: Dict[str, Any]) -> Dict[str, Any]:
    """Skrót na górny pasek: tylko pewne błędy od razu, reszta po czasie (już policzone w `compare`)."""
    c = result["counts"]
    issues = c["wrong_number"] + c["wrong_side"] + c["extra"] + c["missing"]
    return {"level": result["level"], "pct": result["pct"], "issues": issues,
            "certain": c["wrong_number"] + c["wrong_side"], "stale_min": result["stale_min"],
            "ehf_horizon": result["ehf_horizon"]}


def pick_main(runs: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Główny przebieg meczu: przypięty przez admina, inaczej najbardziej zgodny z EHF.

    Remis zgodności rozstrzyga więcej rozstrzygniętych zdarzeń, potem zakończony, potem później zapisany.
    """
    if not runs:
        return None
    pinned = [r for r in runs if r.get("pinned")]
    if pinned:
        return pinned[0]

    def key(r: Dict[str, Any]) -> Tuple[int, int, int, str]:
        return (r.get("pct") if r.get("pct") is not None else -1, r.get("settled") or 0,
                1 if r.get("status") == "finished" else 0, str(r.get("updated_at") or ""))
    return max(runs, key=key)
