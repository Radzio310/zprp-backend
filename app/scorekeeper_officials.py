"""Osoby towarzyszące EHF na miejscach A-E ProEla (czyste funkcje, test bez sieci).

EHF zapisuje oficjeli literami A-H i potrafi pominąć literę (Niemcy: A, B, C, E, F -
bez D). Aplikacja w obecnych wersjach zna tylko A-E, więc F i dalsze przepadały.
Serwer przenosi je na wolne miejsca A-E i tak samo przelicza litery w relacji EHF
przy porównaniu - kara dla „F" u EHF trafia na to samo miejsce co w ProElu.

Litery, które już są w A-E, zostają na swoim miejscu (zgodność z EHF bez zmian).
Gdy osób jest więcej niż wolnych miejsc (np. A-H), nadmiar zostaje bez miejsca.
"""

from typing import Any, Dict, List, Optional

SLOTS = ("A", "B", "C", "D", "E")


def _letter(v: Any) -> str:
    return str(v or "").strip().upper()


def slot_map(officials: Optional[List[Dict[str, Any]]]) -> Dict[str, str]:
    """{litera EHF: miejsce w ProElu} dla liter spoza A-E, które mieszczą się w wolnych miejscach."""
    letters = [_letter(o.get("letter")) for o in officials or [] if o.get("name") and _letter(o.get("letter"))]
    taken = {x for x in letters if x in SLOTS}
    free = [s for s in SLOTS if s not in taken]
    out: Dict[str, str] = {}
    for x in sorted(x for x in letters if x not in SLOTS):
        if not free:
            break
        out[x] = free.pop(0)
    return out


def remap_officials(officials: Optional[List[Dict[str, Any]]]) -> List[Dict[str, Any]]:
    """Lista dla aplikacji: litery spoza A-E przeniesione na wolne miejsca."""
    m = slot_map(officials)
    out = []
    for o in officials or []:
        x = _letter(o.get("letter"))
        out.append({**o, "letter": m.get(x, o.get("letter"))})
    return out


def remap_ticker(ticker: Dict[str, Any], maps: Dict[str, Dict[str, str]]) -> Dict[str, Any]:
    """Kopia relacji EHF z literami oficjeli przeliczonymi tak samo jak w składzie (`maps` po stronie)."""
    if not any(maps.values()):
        return ticker
    events = []
    for e in ticker.get("events") or []:
        p = e.get("player") or {}
        m = maps.get(e.get("side")) or {}
        x = _letter(p.get("letter"))
        if p.get("number") is None and x in m:
            e = {**e, "player": {**p, "letter": m[x]}}
        events.append(e)
    return {**ticker, "events": events}
