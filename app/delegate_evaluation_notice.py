"""Powiadomienie „Pojawiła się ocena delegata" po PIERWSZYM przyjęciu arkusza.

Konto komisji nie widzi linku `ocena2` (tylko sędzia zalogowany u siebie), więc
monitor meczów sam tej oceny nie wykryje. Wiedza przychodzi z aplikacji:
telefon (`/sync`) albo archiwum w tle (`/harvest`) oddaje arkusz do
`upsert_evaluation`. Gdy to NOWY wiersz, wołamy tę samą ścieżkę zdarzeń co
monitor (`_create_event`) - bez drugiej wysyłki.

Zasady: adresaci to para boiskowa meczu; tylko mecze z ostatnich 31 dni;
mecz dopasowany po IdZawody z adresu arkusza (nie po numerze meczu);
jedno zdarzenie na mecz (klucz w `_create_event`, wspólny z monitorem).
Nigdy nie rzuca - zapis oceny jest ważniejszy niż powiadomienie.
"""

from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, List, Optional
from urllib.parse import parse_qsl, urlparse

logger = logging.getLogger(__name__)

WINDOW = timedelta(days=31)


def zawody_id_from_url(url: Any) -> str:
    """IdZawody z adresu formularza `ocena2`; pusty napis, gdy go nie ma."""
    raw = str(url or "").strip()
    if not raw:
        return ""
    for key, value in parse_qsl(urlparse(raw).query, keep_blank_values=True):
        if key.lower() == "idzawody" and value.strip().isdigit():
            return value.strip()
    return ""


def in_window(match_at: Optional[datetime], now: Optional[datetime] = None) -> bool:
    """Tak samo jak `in_lifecycle_window`, ale bez daty nie powiadamiamy."""
    if match_at is None:
        return False
    if match_at.tzinfo is None:
        match_at = match_at.replace(tzinfo=timezone.utc)
    return match_at >= (now or datetime.now(timezone.utc)) - WINDOW


def pick_match(rows: List[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
    """Ten sam match_id bywa w dwóch województwach: bierz aktywny z obsadą."""
    from app.province_match_monitor import evaluated_pair_ids, state_dict

    best = None
    for row in rows:
        if not row.get("active"):
            continue
        if not evaluated_pair_ids(state_dict(row.get("state_json"))):
            continue
        if best is None or (row.get("match_at") or datetime.min.replace(tzinfo=timezone.utc)) > (
            best.get("match_at") or datetime.min.replace(tzinfo=timezone.utc)
        ):
            best = row
    return best


async def _find_matches(zawody_id: str) -> List[Dict[str, Any]]:
    from sqlalchemy import select

    from app.db import database, province_matches

    rows = await database.fetch_all(
        select(
            province_matches.c.province,
            province_matches.c.match_id,
            province_matches.c.match_at,
            province_matches.c.active,
            province_matches.c.state_json,
        ).where(province_matches.c.match_id == zawody_id)
    )
    return [dict(r) for r in rows]


async def _create_event(**kwargs: Any) -> int:
    from app.province_match_monitor import _create_event as create

    return await create(**kwargs)


async def notify_first_evaluation(item: Any, *, now: Optional[datetime] = None) -> int:
    """Zwraca liczbę utworzonych zdarzeń (0 albo 1). Nie rzuca."""
    try:
        from app.delegate_evaluation_archive_rules import has_grades

        if not has_grades(getattr(item, "evaluation", None) or {}):
            return 0  # pusty formularz: delegat jeszcze niczego nie wystawił
        zawody_id = zawody_id_from_url(getattr(item, "source_url", ""))
        if not zawody_id:
            # Telefon wysyła też identyfikator meczu z ZPRP (same cyfry); to ten
            # sam IdZawody, więc brak parametru w adresie nie gubi powiadomienia.
            hinted = str(getattr(item, "match_id", "") or "").strip()
            zawody_id = hinted if hinted.isdigit() else ""
        if not zawody_id:
            logger.info("Ocena delegata: brak IdZawody w adresie, bez powiadomienia (mecz %s)", getattr(item, "match_id", ""))
            return 0
        match = pick_match(await _find_matches(zawody_id))
        if match is None:
            logger.info("Ocena delegata: nie dopasowano meczu IdZawody=%s, bez powiadomienia", zawody_id)
            return 0
        if not in_window(match.get("match_at"), now):
            return 0
        from app.province_match_monitor import (
            delegate_evaluation_body,
            evaluated_pair_ids,
            state_dict,
        )

        state = state_dict(match.get("state_json"))
        code = str(state.get("RozgrywkiCode") or "").strip()
        return await _create_event(
            province=match["province"],
            match_id=str(match["match_id"]),
            match_code=code,
            event_type="delegate_evaluation_available",
            body=delegate_evaluation_body(code),
            judge_ids=evaluated_pair_ids(state),
            state_fp="delegate-evaluation",
            changed_fields=["delegate_note"],
            change_types=["delegate_evaluation_available"],
            preference_keys=["delegateEvaluation"],
            match_at=match["match_at"].isoformat() if match.get("match_at") else None,
        )
    except Exception:  # noqa: BLE001 - powiadomienie nie może zepsuć zapisu oceny
        logger.warning("Ocena delegata: powiadomienie nie powstało", exc_info=True)
        return 0
