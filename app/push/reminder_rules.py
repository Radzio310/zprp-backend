"""Czyste reguły przypomnień o meczu (wiersze `push_schedules`).

Aplikacja planuje przypomnienie przed meczem jako wiersz na serwerze
(`/push/schedule/bulk`). Gdy sędzia oddał mecz na giełdzie albo został zdjęty
z obsady, taki wiersz musi zniknąć - inaczej przypomni o meczu, którego już nie
prowadzi. Bez dostępu do bazy: tu tylko rozpoznanie wiersza i decyzja.
"""
from __future__ import annotations

from typing import Any, Iterable, Mapping, Optional, Tuple


def _clean(value: Any) -> str:
    return str(value if value is not None else "").strip()


def is_match_reminder(data: Optional[Mapping[str, Any]]) -> bool:
    """Wiersz jest przypomnieniem o meczu (starsze i nowsze kształty aplikacji)."""
    d = data or {}
    return bool(
        d.get("match_start_utc")
        or _clean(d.get("type")) == "match_reminder"
        or _clean(d.get("kind")) == "match_countdown"
    )


def reminder_match_keys(data: Optional[Mapping[str, Any]]) -> Tuple[str, str]:
    """(id meczu, numer meczu) z danych wiersza; puste, gdy brak."""
    d = data or {}
    match_id = _clean(d.get("matchId") or d.get("match_id"))
    code = _clean(d.get("matchNumber") or d.get("match_code"))
    return match_id, code


def reminder_is_for_match(
    data: Optional[Mapping[str, Any]], match_id: str, match_code: str = ""
) -> bool:
    """Czy to przypomnienie dotyczy wskazanego meczu (po ID, a gdy go brak, po numerze)."""
    if not is_match_reminder(data):
        return False
    row_id, row_code = reminder_match_keys(data)
    want_id, want_code = _clean(match_id), _clean(match_code)
    if row_id and want_id:
        return row_id == want_id
    # Numer porównujemy DOSŁOWNIE: "JmK/1" i "JMK/1" to dwa różne mecze.
    return bool(row_code and want_code and row_code == want_code)


def holder_rows_say_dropped(rows: Iterable[Mapping[str, Any]]) -> bool:
    """Wiersze `province_match_judges` sędziego dla meczu: czy WSZYSTKIE są nieaktywne.

    Brak wierszy to NIE dowód zdjęcia (mecz ręczny, okręg bez monitora) - wtedy
    przypomnienie leci jak dotąd. Anulujemy tylko, gdy serwer wie, że sędzia
    był w obsadzie i już go tam nie ma.
    """
    rows = list(rows)
    return bool(rows) and not any(bool(r.get("active")) for r in rows)
