"""Protokół meczu EHF (PDF spod `matchReportUrl`) - czyste reguły odczytu tekstu.

Dwa układy (sprawdzone 10.12.2026):
  - przed meczem: „MATCH REPORT / … / 26 W807 R1- / 049 / Team A / GER Germany / Team B / POL Poland /
    … / 11.12.2026 / 18:00”; wynik „- : -” (pusty protokół NIE jest wynikiem 0:0),
  - po meczu: „Match No. / 30 / … / FAROE ISLANDS / POLAND / 29 / 35 / … / WED 9 DEC 2026 / 18:00 / 19:29”,
    a na końcu stolik (SECRETARY, TIMEKEEPER), sędziowie, EHF OBSERVER/SUPERVISOR,
    przerwy na żądanie, rzuty 7 m, widzowie i zawodniczka meczu.

Numer meczu bierzemy z nagłówka protokołu i porównujemy z numerem z identyfikatora EHF
oraz z drużynami; rozbieżność opisujemy, zamiast zgadywać.
"""
from __future__ import annotations

import re
import unicodedata
from typing import Any, Dict, List, Optional

TIME_RE = re.compile(r"^\d{1,2}:\d{2}$")
VERSION = 1


def _fold(text: Any) -> str:
    raw = unicodedata.normalize("NFKD", str(text or ""))
    return "".join(ch for ch in raw if not unicodedata.combining(ch)).upper().strip()


def _int(v: Any) -> Optional[int]:
    try:
        return int(str(v).strip())
    except (TypeError, ValueError):
        return None


def _after(lines: List[str], label: str, start: int = 0) -> Optional[int]:
    for i in range(start, len(lines)):
        if lines[i] == label:
            return i + 1
    return None


def _person(line: str) -> Optional[Dict[str, Any]]:
    """„WITKOWICZ Radoslaw (POL)” -> {name: „Radoslaw Witkowicz”, nation: „POL”}."""
    m = re.match(r"^(.*?)\s*\(([A-Z]{3})\)\s*$", line.strip())
    body, nation = (m.group(1), m.group(2)) if m else (line.strip(), None)
    if not body:
        return None
    parts = body.split()
    upper = [p for p in parts if p.isupper() and len(p) > 1 or p in ("A", "DE", "VAN", "DA")]
    rest = [p for p in parts if p not in upper]
    last = " ".join(p.capitalize() if p.isupper() else p for p in upper)
    name = " ".join(x for x in (" ".join(rest), last) if x) or body
    return {"name": name, "nation": nation}


def _signed(lines: List[str], label: str) -> Optional[Dict[str, Any]]:
    i = _after(lines, label)
    if i is None or i >= len(lines):
        return None
    return _person(lines[i])


def _timeouts(lines: List[str], start: int) -> List[str]:
    """Czasy przerw: w tekście PDF stoją zaraz po etykietach „No. of 7 m / Goals 7 m”."""
    i = _after(lines, "Goals 7 m", start)
    out: List[str] = []
    while i is not None and i < len(lines) and TIME_RE.match(lines[i]):
        out.append(lines[i])
        i += 1
    return out


def _seven_m(lines: List[str], start: int) -> Dict[str, Optional[int]]:
    i = _after(lines, "Goals 7 m", start)
    nums: List[int] = []
    while i is not None and i < len(lines) and len(nums) < 12:
        if TIME_RE.match(lines[i]):
            i += 1
            continue
        n = _int(lines[i])
        if n is None:
            break
        nums.append(n)
        i += 1
    return {"given": nums[0] if len(nums) >= 2 else None, "goals": nums[1] if len(nums) >= 2 else None}


def parse(text: str, expected_number: Optional[int] = None, expected: Optional[Dict[str, Dict[str, Any]]] = None,
          url: Optional[str] = None, fetched_at: Optional[str] = None) -> Dict[str, Any]:
    """Dane z protokołu. `expected` = {"home": {"nation", "name"}, "away": {...}} do sprawdzenia drużyn."""
    lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
    out: Dict[str, Any] = {"version": VERSION, "number": None, "confirmed": False, "final": False, "start_time": None,
                           "finish_time": None, "spectators": None, "timeouts": {"home": [], "away": []}, "seven_m": None,
                           "player_of_match": None, "table": {"secretary": None, "timekeeper": None}, "observer": None,
                           "supervisor": None, "url": url, "fetched_at": fetched_at, "mismatch": None}
    teams: List[str] = []
    i = _after(lines, "Match No.")
    if i is not None and i < len(lines) and _int(lines[i]) is not None:
        # Układ po meczu.
        out["final"] = True
        out["number"] = f"{_int(lines[i]):03d}"
        j = _after(lines, "Final Result")
        if j is not None:
            names = [ln for ln in lines[j:j + 8] if ln not in ("A", "B")]
            teams = names[:2]
        k = _after(lines, "Finish Time")
        if k is not None:
            times = [ln for ln in lines[k:k + 6] if TIME_RE.match(ln)]
            out["start_time"], out["finish_time"] = (times + [None, None])[:2]
        a = _after(lines, "Responsible official for team A")
        b = _after(lines, "Responsible official for team B")
        if a is not None:
            out["timeouts"]["home"] = _timeouts(lines, a)
        if b is not None:
            out["timeouts"]["away"] = _timeouts(lines, b)
        if a is not None and b is not None:
            out["seven_m"] = {"home": _seven_m(lines, a), "away": _seven_m(lines, b)}
        s = _after(lines, "No. of spectators")
        if s is not None and s < len(lines):
            out["spectators"] = _int(lines[s])
        out["table"] = {"secretary": _signed(lines, "SECRETARY"), "timekeeper": _signed(lines, "TIMEKEEPER")}
        out["observer"] = _signed(lines, "EHF OBSERVER")
        out["supervisor"] = _signed(lines, "EHF SUPERVISOR")
        p = _after(lines, "the Match")
        if p is not None and p + 3 < len(lines):
            fam, given = lines[p + 2], lines[p + 3]
            out["player_of_match"] = {"team": lines[p], "number": _int(lines[p + 1]), "name": f"{given} {fam}".strip()}
    else:
        # Pusty protokół przed meczem: kod rozgrywek w jednym wierszu, numer w następnym.
        for idx, ln in enumerate(lines[:12]):
            if re.fullmatch(r"\d{3}", ln):
                out["number"] = ln
                break
            m = re.search(r"\b(\d{3})\s*$", ln)
            if m and idx > 1 and "W" in ln:
                out["number"] = m.group(1)
                break
        for label in ("Team A", "Team B"):
            j = _after(lines, label)
            if j is not None and j < len(lines):
                teams.append(lines[j])
        tm = [ln for ln in lines if TIME_RE.match(ln)]
        out["start_time"] = tm[0] if tm else None

    issues: List[str] = []
    if out["number"] is None:
        issues.append("Brak numeru meczu w protokole.")
    elif expected_number is not None and _int(out["number"]) != expected_number:
        issues.append(f"Protokół podaje numer {out['number']}, identyfikator EHF {expected_number:03d}.")
    if expected and teams:
        for side, got in zip(("home", "away"), teams):
            want = expected.get(side) or {}
            code, name = _fold(want.get("nation")), _fold(want.get("name"))
            g = _fold(got)
            if code and not (g.startswith(code + " ") or g == code or (name and name in g) or (name and g in name)):
                issues.append(f"Drużyna {'gospodarzy' if side == 'home' else 'gości'} w protokole: {got}.")
    out["mismatch"] = " ".join(issues) or None
    out["confirmed"] = out["number"] is not None and not issues
    return out
