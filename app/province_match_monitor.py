from __future__ import annotations

from app.zprp_details import details_url

import asyncio
import hashlib
import json
import logging
import os
import re
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Iterable, List, Optional, Sequence
from urllib.parse import urlencode
from zoneinfo import ZoneInfo

from bs4 import BeautifulSoup
from httpx import AsyncClient
from sqlalchemy import and_, delete, func, insert, or_, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app.db import (
    database,
    province_match_events,
    province_match_judges,
    province_match_notifications,
    province_match_sync_runs,
    province_match_sync_leases,
    province_matches,
    province_judges,
    push_tokens,
)
from app.deps import get_settings
# Konta wojewódzkie mieszkają w liściu, bo pytają o nie także moduł giełdy
# meczów i panel administratora - a żadne z nich nie ma po co ciągnąć za sobą
# całego crawlera. Nazwy zmiennych i reguła schodzenia do konta monitora są
# tam opisane w jednym miejscu.
# `state_dict` zamiast golego `dict(...)` na kolumnach JSON: asyncpg pod
# `databases` bez kodeka jsonb oddaje JSONB SUROWYM NAPISEM, a
# `dict("...")` na niepustym napisie rzuca ValueError. Monitor umieral przez
# to na PIERWSZYM istniejacym wierszu, ktorego stan probowal odczytac -
# nowe mecze (np. powierzona II liga z dopiero co opublikowana obsada)
# nie dochodzily do zapisu, a niczego nie odswiezal. Lokalnie (SQLite w
# testach) kolumna wraca slownikiem, wiec pekalo wylacznie na produkcji.
from app.match_market_rules import state_dict
from app.zprp_public.referee_placeholder import is_blank_name, is_placeholder_name
from app.zprp_accounts import (  # noqa: F401  (re-eksport dla zgodności)
    PROVINCE_ENV_SUFFIXES,
    configured_provinces,
    normalize_province,
)
from app.utils import fetch_with_correct_encoding
from app.zprp.officials import (
    _build_judge_matches_path,
    _parse_match_rows_from_soup,
)
from app.zprp.schedule import (
    _detect_sex_from_kategoria_value,
    _login_zprp_and_get_cookies,
    _parse_matches_table,
    _parse_select_options,
    _pick_season_id,
)

logger = logging.getLogger("app.province_match_monitor")
WARSAW = ZoneInfo("Europe/Warsaw")

EVENT_NOTIFICATION_TITLES: Dict[str, str] = {
    "match_added": "🆕 Nowy mecz w obsadzie",
    "match_removed": "🗑️ Mecz usunięty",
    "assignment_removed": "🗑️ Zmiana w Twojej obsadzie",
    "match_date_changed": "🕒 Zmieniono termin meczu",
    "lineup_changed": "👥 Zmieniono obsadę meczu",
    "match_data_changed": "✏️ Zmieniono dane meczu",
    "match_updated": "🔔 Zaktualizowano Twój mecz",
    "match_info_updated": "ℹ️ Zaktualizowano dane meczu",
    "protocol_approved": "✅ Protokół meczu zatwierdzony",
    "protocol_reopened": "↩️ Cofnięto zatwierdzenie protokołu",
    "delegate_evaluation_available": "📝 Pojawiła się ocena delegata",
}


def notification_title(event_type: str) -> str:
    return EVENT_NOTIFICATION_TITLES.get(event_type, "🔔 Zmiana w Twoim meczu")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _str(value: Any) -> str:
    return "" if value is None else str(value).strip()


def _has_clock(value: Any) -> bool:
    """Czy źródłowy termin zawiera jawne HH:MM (również prawdziwe 00:00)."""
    return bool(re.search(r"[T\s]\d{1,2}:\d{2}", _str(value)))


def parse_match_at(value: Any) -> Optional[datetime]:
    raw = _str(value)
    if not raw:
        return None
    raw = raw.replace("T", " ").replace("Z", "+00:00")
    try:
        dt = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=WARSAW)
    return dt.astimezone(timezone.utc)


def is_eligible_for_refresh(state: Dict[str, Any], approved: bool = False, now: Optional[datetime] = None) -> bool:
    # Zatwierdzone mecze obsługuje osobny, lekki przebieg `status`. Pełny i
    # publiczny monitor nie powinny ponownie pobierać całego historycznego
    # meczu tylko po to, by sprawdzić dwie wartości cyklu życia protokołu.
    if approved:
        return False
    match_at = parse_match_at(state.get("data_fakt") or state.get("data_prop"))
    if match_at is None:
        return True
    return match_at >= (now or _now()) - timedelta(days=31)


#: Jak swiezo widziany mecz jest bezpieczny od wygaszania przez pelny przebieg.
#:
#: Doba z zapasem: pelne przebiegi chodza raz na dobe, lekkie co kilkanascie
#: minut. Mecz zywy na czyjejs prywatnej liscie ma `last_seen_at` sprzed minut;
#: mecz naprawde usuniety znika takze z list sedziow, wiec jego znacznik szybko
#: sie starzeje i wygaszanie rusza jak dotad.
_FULL_MISS_GRACE_HOURS = max(1, int(os.getenv("ZPRP_MATCH_MONITOR_FULL_MISS_GRACE_HOURS", "26")))

#: Okno „goracego" przebiegu - mecze, ktore odbywaja sie lada dzien.
#:
#: Czternascie dni do przodu i dwa wstecz. Wstecz, bo po meczu jeszcze dlugo
#: zmienia sie wynik i status protokolu, a to tez sa powiadomienia.
_HOT_DAYS = max(1, int(os.getenv("ZPRP_MATCH_MONITOR_HOT_DAYS", "14")))
_HOT_PAST_DAYS = max(0, int(os.getenv("ZPRP_MATCH_MONITOR_HOT_PAST_DAYS", "2")))

#: Zasieg „cieplego" przebiegu - reszta znanego sezonu.
_WARM_DAYS = max(_HOT_DAYS + 1, int(os.getenv("ZPRP_MATCH_MONITOR_WARM_DAYS", "120")))

#: Ile meczow odpytujemy w jednym przebiegu publicznym.
#:
#: Bezpiecznik, nie miara. Po drugiej stronie stoi serwis calego zwiazku i
#: jestesmy tam gosciem - lepiej dokonczyc w nastepnym przebiegu niz zrobic
#: szturm. Mecze ida od najblizszych, wiec przyciecie zabiera te najmniej pilne.
_PUBLIC_LIMIT = max(10, int(os.getenv("ZPRP_MATCH_MONITOR_PUBLIC_LIMIT", "150")))

FINGERPRINT_FIELDS: Sequence[str] = (
    "RozgrywkiCode",
    "data_fakt",
    "ID_zespoly_gosp_ZespolNazwa",
    "ID_zespoly_gosc_ZespolNazwa",
    "NrSedzia_pierwszy_nazwisko",
    "NrSedzia_drugi_nazwisko",
    "NrSedzia_sekretarz_nazwisko",
    "NrSedzia_czas_nazwisko",
    "NrSedzia_delegat_nazwisko",
    "NrSedzia_delegat2_nazwisko",
    "delegate_note",
    "Hala_nazwa",
    "Hala_miasto",
    "Hala_ulica",
    "Hala_numer",
    "host_contact",
    "guest_contact",
    "host_swapped",
    "wynik_gosp_full",
    "wynik_gosc_full",
    "wynik_gosp_pol",
    "wynik_gosc_pol",
    "dogrywka_karne_gosp",
    "dogrywka_karne_gosc",
    "karne_ile_gosp",
    "karne_bramki_gosp",
    "karne_ile_gosc",
    "karne_bramki_gosc",
    "timeout1_gosp",
    "timeout2_gosp",
    "timeout3_gosp",
    "timeout1_gosc",
    "timeout2_gosc",
    "timeout3_gosc",
    "widzowie",
    "protocol_status",
)

LIGHT_FIELDS: Sequence[str] = (
    "RozgrywkiCode",
    "data_fakt",
    "ID_zespoly_gosp_ZespolNazwa",
    "ID_zespoly_gosc_ZespolNazwa",
    "NrSedzia_pierwszy_nazwisko",
    "NrSedzia_drugi_nazwisko",
    "NrSedzia_sekretarz_nazwisko",
    "NrSedzia_czas_nazwisko",
    "NrSedzia_delegat_nazwisko",
    "NrSedzia_delegat2_nazwisko",
    "delegate_note",
    "Hala_nazwa",
    "Hala_miasto",
    "Hala_ulica",
    "Hala_numer",
    "host_contact",
    "guest_contact",
    "host_swapped",
    "wynik_gosp_full",
    "wynik_gosc_full",
    "wynik_gosp_pol",
    "wynik_gosc_pol",
    "dogrywka_karne_gosp",
    "dogrywka_karne_gosc",
)


def fingerprint(state: Dict[str, Any]) -> str:
    canonical = {key: state.get(key, "") for key in FINGERPRINT_FIELDS}
    raw = json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _projection_changed(old: Dict[str, Any], new: Dict[str, Any], fields: Sequence[str]) -> bool:
    return any(old.get(key, "") != new.get(key, "") for key in fields)


def _merge_partial_state(old: Optional[Dict[str, Any]], partial: Dict[str, Any]) -> Dict[str, Any]:
    if not old:
        return dict(partial)
    return {**old, **partial}


def _private_to_state(match: Dict[str, Any]) -> Dict[str, Any]:
    hall = match.get("hall") or {}
    venue = hall.get("venue") or {}
    teams = match.get("teams") or {}
    result = match.get("result") or {}
    full = result.get("full") or {}
    half = result.get("half") or {}
    pens = result.get("penalties") or {}
    officials = match.get("officials") or {}
    return {
        "Id": _str(match.get("IdZawody")),
        "RozgrywkiCode": _str(match.get("match_code")),
        "season": _str(match.get("season")),
        "data_fakt": _str(match.get("data_fakt")),
        "data_fakt_time_known": _has_clock(match.get("data_fakt")),
        "ID_zespoly_gosp_ZespolNazwa": _str(teams.get("host")),
        "ID_zespoly_gosc_ZespolNazwa": _str(teams.get("guest")),
        "NrSedzia_pierwszy_nazwisko": _str(officials.get("referee1")),
        "NrSedzia_drugi_nazwisko": _str(officials.get("referee2")),
        "NrSedzia_sekretarz_nazwisko": _str(officials.get("secretary")),
        "NrSedzia_czas_nazwisko": _str(officials.get("timekeeper")),
        "NrSedzia_delegat_nazwisko": _str(officials.get("delegate")),
        "NrSedzia_delegat2_nazwisko": _str(officials.get("delegate2")),
        "delegate_note": _str(match.get("delegate_note")),
        "Hala_nazwa": _str(venue.get("name")),
        "Hala_miasto": _str(venue.get("city")),
        "Hala_ulica": _str(venue.get("street")),
        "Hala_numer": _str(venue.get("number")),
        "host_contact": match.get("host_contact") or {},
        "guest_contact": match.get("guest_contact") or {},
        "host_swapped": bool(result.get("host_swapped")),
        "wynik_gosp_full": _str(full.get("host")),
        "wynik_gosc_full": _str(full.get("guest")),
        "wynik_gosp_pol": _str(half.get("host")),
        "wynik_gosc_pol": _str(half.get("guest")),
        "dogrywka_karne_gosp": _str(pens.get("host")),
        "dogrywka_karne_gosc": _str(pens.get("guest")),
    }


def _schedule_to_state(match: Dict[str, Any]) -> Dict[str, Any]:
    state = dict(match)
    state["Id"] = _str(match.get("IdZawody") or match.get("Id"))
    state["RozgrywkiCode"] = _str(match.get("RozgrywkiCode"))
    return state


#: Pary (numer, nazwisko) obsady. Pusta odpowiedz publicznego API nie ma prawa
#: kasowac tych pol - ale NAZWISKO NIGDY NIE ZOSTAJE SAMO, bez swojego numeru.
#:
#: Prywatna lista sedziego zna pelna obsade swoich meczow, a publiczne API bywa
#: ubozsze i przy czesci rozgrywek oddaje te pola puste. Nadpisanie pustka
#: wycinalo nazwiska, a na nich stoi cala gielda ("moj mecz" = `slots_held_by`
#: po tych polach) i powiadomienia o zmianach obsady.
#:
#: Sama obecnosc pola to jednak za slaby warunek, zeby cokolwiek zachowywac.
#: ZPRP po zdjeciu sedziego wpisuje w kolumne numeru "0" przy PUSTYM nazwisku,
#: wiec pierwsza wersja tej bramki zostawiala w stanie nazwisko czlowieka,
#: ktorego przy meczu juz nie ma - numer "0" obok "WITKOWICZ Radoslaw".
#: Sprawdzone wprost na publicznym API: powierzona grupa II ligi (IIM4,
#: SLASKIE) oddaje przy obsadzonych meczach PELNE numery i nazwiska
#: (np. 865 "LESIAK Urszula"), a puste gniazda jako "" albo "0". Numer jest
#: wiec wiarygodna odpowiedzia o cala role: gdy API go podaje - w tym "0" -
#: rzadzi API; gdy milczy, zostaje to, co wiemy z prywatnej listy.
_CREW_FIELD_PAIRS = (
    ("NrSedzia_pierwszy", "NrSedzia_pierwszy_nazwisko"),
    ("NrSedzia_drugi", "NrSedzia_drugi_nazwisko"),
    ("NrSedzia_sekretarz", "NrSedzia_sekretarz_nazwisko"),
    ("NrSedzia_czas", "NrSedzia_czas_nazwisko"),
    ("NrSedzia_delegat", "NrSedzia_delegat_nazwisko"),
    ("NrSedzia_delegat2", "NrSedzia_delegat2_nazwisko"),
)

#: Pole obsady -> pole z NUMEREM tej samej roli (numer wskazuje sam na siebie).
_CREW_ID_FIELD: Dict[str, str] = {
    field: id_field
    for id_field, name_field in _CREW_FIELD_PAIRS
    for field in (id_field, name_field)
}

_CREW_STATE_KEYS = tuple(_CREW_ID_FIELD)


def _crew_judge_ids(state: Dict[str, Any]) -> List[str]:
    """Wszystkie numery obsady zwrócone dla meczu przez ZPRP.

    Pełne szczegóły meczu są wspólnym, komisjyjnym źródłem prawdy. Dzięki
    temu jeden pobrany mecz zasila kalendarz KAŻDEJ osoby z obsady, także tej,
    która nie uruchomiła aplikacji i nie ma tokenu push.
    """
    return sorted(
        {
            value
            for id_field, name_field in _CREW_FIELD_PAIRS
            if (value := _str(state.get(id_field)))
            and value != "0"
            and value.isdigit()
            # „--- ---" to puste pole (placeholder ZPRP), także z numerem.
            and not is_placeholder_name(state.get(name_field))
        }
    )


def evaluated_pair_ids(state: Dict[str, Any]) -> List[str]:
    """Para boiskowa meczu - jedyni adresaci powiadomienia o ocenie delegata.

    Ocenia się sędziów boiskowych (NrSedzia_pierwszy/drugi), nie stolik i nie
    samego delegata. Puste pole ZPRP („--- ---") nie jest sędzią.
    """
    return sorted(
        {
            value
            for id_field, name_field in _CREW_FIELD_PAIRS[:2]
            if (value := _str(state.get(id_field)))
            and value != "0"
            and value.isdigit()
            and not is_placeholder_name(state.get(name_field))
        }
    )


def delegate_evaluation_body(code: str) -> str:
    return f"Pojawiła się ocena delegata dla meczu {code}"


def _api_to_state(payload: Dict[str, Any], base: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    rows = payload.get("0")
    match = rows[0] if isinstance(rows, list) and rows else None
    if not isinstance(match, dict):
        return None
    state = dict(base)
    for key, value in match.items():
        incoming = _str(value) if not isinstance(value, (dict, list)) else value
        if (
            key in _CREW_STATE_KEYS
            and incoming == ""
            and _str(base.get(key))
            and not _str(match.get(_CREW_ID_FIELD[key]))
        ):
            # Wzbogacamy, nie zubozamy - patrz nota przy `_CREW_FIELD_PAIRS`.
            # Ostatni warunek: API nie powiedzialo o tej roli NIC. Gdy podalo
            # numer (choćby "0" = gniazdo puste), jego odpowiedz rzadzi CALA
            # para i nazwisko schodzi razem z numerem.
            continue
        state[key] = incoming
    state["Id"] = _str(match.get("Id") or base.get("Id"))
    state["RozgrywkiCode"] = _str(match.get("RozgrywkiCode") or base.get("RozgrywkiCode"))
    incoming_date = match.get("data_fakt") or match.get("data_prop")
    state["data_fakt"] = _str(incoming_date or base.get("data_fakt"))
    if incoming_date:
        state["data_fakt_time_known"] = _has_clock(incoming_date)
    state["host_swapped"] = _str(match.get("zamiana")) == "1"
    # Brak flagi (także null/pusty tekst) nie jest cofnięciem zatwierdzenia.
    # Uboższa odpowiedź API resetowała status, a kolejny odczyt wysyłał
    # identyczne „zatwierdzono” z innym fingerprintem całego meczu.
    approval_flag = _str(match.get("protokol_zatwierdz"))
    if approval_flag in {"0", "1"}:
        state["protocol_status"] = "approved" if approval_flag == "1" else "before_approval"
    for key in ("delegate_note", "host_contact", "guest_contact", "season", "runda", "kolejka"):
        if not state.get(key) and base.get(key):
            state[key] = base[key]
    return state


def _changed(old: Dict[str, Any], new: Dict[str, Any], *keys: str) -> bool:
    return any(old.get(k, "") != new.get(k, "") for k in keys)


def _was_added(old: Dict[str, Any], new: Dict[str, Any], *keys: str) -> bool:
    """Czy któreś z pól dopiero się POJAWIŁO - wcześniej puste, teraz z treścią.

    Odpowiednik `wasAdded` z aplikacji (`utils/matchNotificationsEngine.ts`).
    Rozróżnienie „dodano" od „edytowano" musi wychodzić z tej samej reguły po
    obu stronach, bo obie opisują to samo zdarzenie temu samemu sędziemu -
    raz w dzwonku w aplikacji, raz powiadomieniem systemowym.
    """
    return any(not _str(old.get(k)) and bool(_str(new.get(k))) for k in keys)


def _display_match_at(value: Any) -> str:
    match_at = parse_match_at(value)
    return match_at.astimezone(WARSAW).strftime("%d.%m.%Y, %H:%M") if match_at else _str(value)


def _match_details(state: Dict[str, Any]) -> str:
    parts: List[str] = []
    teams = " – ".join(
        filter(
            None,
            [
                _str(state.get("ID_zespoly_gosp_ZespolNazwa")),
                _str(state.get("ID_zespoly_gosc_ZespolNazwa")),
            ],
        )
    )
    if teams:
        parts.append(teams)
    match_at = _display_match_at(state.get("data_fakt") or state.get("data_prop"))
    if match_at:
        parts.append(match_at)
    venue = ", ".join(
        filter(
            None,
            [
                _str(state.get("Hala_nazwa")),
                _str(state.get("Hala_miasto")),
            ],
        )
    )
    if venue:
        parts.append(venue)
    return " • ".join(parts)


def build_change_events(
    old: Dict[str, Any],
    new: Dict[str, Any],
    *,
    now: Optional[datetime] = None,
) -> List[Dict[str, Any]]:
    """Zwraca najwyżej jedno, kanoniczne zdarzenie dla jednej rewizji meczu.

    ZPRP często zapisuje kilka pól jednocześnie. Rozbijanie takiej rewizji na
    osobne zdarzenia było bezpośrednią przyczyną serii niemal identycznych
    pushy. Tutaj najpierw klasyfikujemy wszystkie zmiany, a dopiero potem
    składamy jeden komunikat i jeden klucz idempotencji.
    """
    current = now or _now()
    code = _str(new.get("RozgrywkiCode") or old.get("RozgrywkiCode"))
    match_at = parse_match_at(new.get("data_fakt") or new.get("data_prop"))
    is_future = match_at is None or match_at > current
    in_lifecycle_window = match_at is None or match_at >= current - timedelta(days=31)

    changed_fields: List[str] = []
    labels: List[str] = []
    preference_keys: List[str] = []
    semantic_types: List[str] = []
    important = False

    def add(
        fields: Sequence[str],
        label: str,
        preference: str,
        semantic_type: str,
        *,
        external: bool,
    ) -> None:
        nonlocal important
        for field in fields:
            if old.get(field, "") != new.get(field, "") and field not in changed_fields:
                changed_fields.append(field)
        if label not in labels:
            labels.append(label)
        # Tylko kategoria, która faktycznie może wysłać push, bierze udział w
        # decyzji preferencji. Informacyjny kontakt dołączony do ważnej zmiany
        # terminu nie może obejść wyłączonego przełącznika „Termin i miejsce".
        if external and preference not in preference_keys:
            preference_keys.append(preference)
        if semantic_type not in semantic_types:
            semantic_types.append(semantic_type)
        important = important or external

    date_changed = _changed(old, new, "data_fakt")
    if is_future and date_changed:
        add(("data_fakt",), "termin", "scheduleVenue", "match_date_changed", external=True)

    venue_fields = ("Hala_nazwa", "Hala_miasto", "Hala_ulica", "Hala_numer")
    if is_future and _changed(old, new, *venue_fields):
        add(venue_fields, "hala", "scheduleVenue", "venue_changed", external=True)

    teams_fields = (
        "ID_zespoly_gosp_ZespolNazwa",
        "ID_zespoly_gosc_ZespolNazwa",
        "RozgrywkiCode",
    )
    changed_team_fields = [
        field for field in teams_fields if _changed(old, new, field)
    ]
    if bool(old.get("host_swapped")) != bool(new.get("host_swapped")):
        changed_team_fields.append("host_swapped")
    if is_future and changed_team_fields:
        add(tuple(changed_team_fields), "dane organizacyjne", "scheduleVenue", "teams_changed", external=True)

    lineup_fields = (
        "NrSedzia_pierwszy_nazwisko",
        "NrSedzia_drugi_nazwisko",
        "NrSedzia_sekretarz_nazwisko",
        "NrSedzia_czas_nazwisko",
        "NrSedzia_delegat_nazwisko",
        "NrSedzia_delegat2_nazwisko",
    )
    if is_future and _changed(old, new, *lineup_fields):
        add(lineup_fields, "obsada", "lineup", "lineup_changed", external=True)

    old_status = _str(old.get("protocol_status"))
    new_status = _str(new.get("protocol_status"))
    if in_lifecycle_window and old_status and old_status != new_status:
        if new_status == "approved":
            add(("protocol_status",), "zatwierdzenie protokołu", "protocolStatus", "protocol_approved", external=True)
        elif old_status == "approved":
            add(("protocol_status",), "cofnięcie zatwierdzenia", "protocolStatus", "protocol_reopened", external=True)

    old_delegate_note = _str(old.get("delegate_note"))
    new_delegate_note = _str(new.get("delegate_note"))
    delegate_evaluation_appeared = (
        (not old_delegate_note and bool(new_delegate_note))
        or ("ocena2" not in old_delegate_note.lower() and "ocena2" in new_delegate_note.lower())
    )
    if in_lifecycle_window and delegate_evaluation_appeared:
        add(("delegate_note",), "ocena delegata", "delegateEvaluation", "delegate_evaluation_available", external=True)

    # Pola informacyjne są widoczne w skrzynce, ale nigdy nie budzą telefonu.
    # Po rozpoczęciu meczu nie tworzymy nawet wpisu historycznego — wynik i
    # pozostałe dane są wtedy dostępne bezpośrednio w szczegółach meczu.
    if is_future:
        contact_fields = ("host_contact", "guest_contact")
        if _changed(old, new, *contact_fields):
            add(contact_fields, "kontakty klubów", "changeMatchData", "contacts_changed", external=False)
        result_fields = tuple(
            key
            for key in FINGERPRINT_FIELDS
            if key.startswith(("wynik_", "dogrywka_", "karne_", "timeout"))
        ) + ("widzowie",)
        if _changed(old, new, *result_fields):
            add(result_fields, "dane techniczne", "changeMatchData", "result_changed", external=False)

    if not changed_fields:
        return []

    if semantic_types == ["protocol_approved"]:
        event_type = "protocol_approved"
        body = f"Zatwierdzono protokół meczu {code} w bazie ZPRP"
    elif semantic_types == ["protocol_reopened"]:
        event_type = "protocol_reopened"
        body = f"Cofnięto zatwierdzenie protokołu meczu {code}"
    elif semantic_types == ["delegate_evaluation_available"]:
        event_type = "delegate_evaluation_available"
        body = delegate_evaluation_body(code)
    else:
        event_type = "match_updated" if important else "match_info_updated"
        prefix = "Zaktualizowano mecz" if important else "Zaktualizowano dane meczu"
        body = f"{prefix} {code}: {', '.join(labels)}"

    # Ocena dotyczy pary boiskowej - tylko ona dostaje powiadomienie.
    only_judge_ids = (
        evaluated_pair_ids(new)
        if event_type == "delegate_evaluation_available"
        else None
    )
    return [
        {
            "event_type": event_type,
            "body": body,
            "only_judge_ids": only_judge_ids,
            "priority": "important" if important else "info",
            "external_push": important,
            "changed_fields": changed_fields,
            "change_types": semantic_types,
            "preference_keys": preference_keys,
            "match_at": match_at.isoformat() if match_at else None,
        }
    ]


def _prefs_allow(
    prefs: Any,
    event_type: str,
    *,
    preference_keys: Optional[Sequence[str]] = None,
) -> bool:
    from app.push.preferences import province_event_allowed

    return province_event_allowed(
        prefs,
        event_type,
        preference_keys=preference_keys,
    )


async def _active_judge_ids(province: str) -> List[str]:
    """Pełny skład okręgu do odczytu przez konto komisji.

    Token push mówi wyłącznie, komu można wysłać powiadomienie. Nie może
    decydować, czy mecz sędziego istnieje w kalendarzu komisji.
    """
    from app.mentoring_notifications import monitored_judges
    from app.settlement_province import spellings

    mentored_ids = await monitored_judges(province)
    variants = spellings(province)
    roster_rows = await database.fetch_all(
        select(province_judges.c.judge_id, province_judges.c.province).where(
            province_judges.c.province.in_(variants or [province])
        )
    )
    token_rows = await database.fetch_all(
        select(push_tokens.c.judge_id, push_tokens.c.province)
        .where(or_(push_tokens.c.app_variant == "baza", push_tokens.c.app_variant.is_(None)))
        .where(push_tokens.c.judge_id.is_not(None))
    )
    judge_ids = sorted({_str(row["judge_id"]) for row in token_rows if _str(row["judge_id"])})
    known_rows = await database.fetch_all(
        select(province_judges.c.judge_id, province_judges.c.province).where(
            province_judges.c.judge_id.in_(judge_ids or ["__none__"])
        )
    )
    known_provinces = {
        _str(row["judge_id"]): normalize_province(row["province"])
        for row in known_rows
    }
    return sorted(
        set(mentored_ids)
        | {
            _str(row["judge_id"])
            for row in roster_rows
            if _str(row["judge_id"])
        }
        | {
            _str(row["judge_id"])
            for row in token_rows
            if _str(row["judge_id"])
            and (
                normalize_province(row["province"]) == province
                or known_provinces.get(_str(row["judge_id"])) == province
            )
        }
    )


async def _target_judges(province: str, match_id: str) -> List[str]:
    rows = await database.fetch_all(
        select(province_match_judges.c.judge_id)
        .where(province_match_judges.c.province == province)
        .where(province_match_judges.c.match_id == match_id)
        .where(province_match_judges.c.active.is_(True))
    )
    return sorted({_str(row["judge_id"]) for row in rows if _str(row["judge_id"])})


async def _create_event(
    province: str,
    match_id: str,
    match_code: str,
    event_type: str,
    body: str,
    judge_ids: Iterable[str],
    state_fp: str,
    previous_state: Optional[Dict[str, Any]] = None,
    *,
    priority: str = "important",
    external_push: bool = True,
    changed_fields: Optional[Sequence[str]] = None,
    change_types: Optional[Sequence[str]] = None,
    preference_keys: Optional[Sequence[str]] = None,
    match_at: Optional[str] = None,
    only_judge_ids: Optional[Iterable[str]] = None,
) -> int:
    targets = sorted({_str(j) for j in judge_ids if _str(j)})
    if only_judge_ids is not None:
        allowed = {_str(j) for j in only_judge_ids if _str(j)}
        targets = [j for j in targets if j in allowed]
    if event_type == "delegate_evaluation_available" and targets:
        # Sędzia, który wyłączył udostępnianie arkuszy, nie dostaje zaproszenia
        # do oceny, której i tak by nie zobaczył. Treści w powiadomieniu nie ma.
        from app.delegate_sharing import opted_out_judges

        opted_out = await opted_out_judges()
        targets = [j for j in targets if j not in opted_out]
    if not targets:
        return 0
    if event_type in {"protocol_approved", "protocol_reopened"}:
        # An approval belongs to the protocol lifecycle, not to the score/venue
        # fingerprint. A real reopening starts a new cycle; unrelated edits do not.
        from sqlalchemy import cast
        from sqlalchemy.dialects.postgresql import JSONB

        lifecycle = await database.fetch_one(select(
            province_match_events.c.id, province_match_events.c.event_type,
            province_match_events.c.data_json,
        ).where(
            province_match_events.c.province == province,
            province_match_events.c.match_id == match_id,
            or_(province_match_events.c.event_type.in_(["protocol_approved", "protocol_reopened"]),
                cast(province_match_events.c.data_json, JSONB)["change_types"].contains(["protocol_approved"]),
                cast(province_match_events.c.data_json, JSONB)["change_types"].contains(["protocol_reopened"])),
        ).order_by(province_match_events.c.id.desc()).limit(1))
        if lifecycle:
            types = state_dict(lifecycle["data_json"]).get("change_types") or [lifecycle["event_type"]]
            if event_type in types:
                return 0
        state_fp = f"protocol-cycle:{lifecycle['id'] if lifecycle else 0}"
    event_key_raw = f"{province}|{match_id}|{event_type}|{body}|{state_fp}"
    if event_type == "delegate_evaluation_available":
        # Jedno powiadomienie na mecz, bez względu na to, która droga je zgłosi
        # (monitor czy archiwum ocen) i ile razy ocena zostanie poprawiona.
        event_key_raw = f"{province}|{match_id}|delegate_evaluation_available"
    event_key = hashlib.sha256(event_key_raw.encode("utf-8")).hexdigest()
    data = {
        "kind": "province_match_change",
        "event_type": event_type,
        "province": province,
        "match_id": match_id,
        "matchNumber": match_code,
        "event_key": event_key,
        "priority": priority,
        "external_push": external_push,
        "changed_fields": list(changed_fields or []),
        "change_types": list(change_types or [event_type]),
        "preference_keys": list(preference_keys or []),
        "match_at": match_at or "",
        # One identifier per revision: retry coalesces, while a later lineup
        # change must not replace an independent approval/date notification.
        "notificationThread": (
            f"new-match-{match_id}" if event_type == "match_added"
            else f"province-match-event:{event_key}"
        ),
        "notificationExpiresAt": str(int((_now() + timedelta(
            days=7 if event_type == "match_added" else 1
        )).timestamp())),
        **({"mentoring_previous_refs": [previous_state.get("NrSedzia_pierwszy"), previous_state.get("NrSedzia_drugi")]} if previous_state else {}),
    }
    title = notification_title(event_type)
    stmt = (
        pg_insert(province_match_events)
        .values(
            event_key=event_key,
            province=province,
            match_id=match_id,
            match_code=match_code,
            event_type=event_type,
            title=title,
            body=body,
            data_json=data,
            target_judge_ids=targets,
        )
        .on_conflict_do_nothing(index_elements=[province_match_events.c.event_key])
        .returning(province_match_events.c.id)
    )
    event_id = await database.fetch_val(stmt)
    if not event_id and event_type == "delegate_evaluation_available":
        return 0  # ten mecz już był ogłoszony drugą drogą
    if not event_id:
        event_id = await database.fetch_val(
            select(province_match_events.c.id).where(
                province_match_events.c.event_key == event_key
            )
        )
    if not event_id:
        return 0
    devices = await database.fetch_all(
        select(
            push_tokens.c.installation_id,
            push_tokens.c.judge_id,
            push_tokens.c.notification_prefs,
            push_tokens.c.app_id,
        )
        .where(push_tokens.c.judge_id.in_(targets))
        .where(or_(push_tokens.c.app_variant == "baza", push_tokens.c.app_variant.is_(None)))
    )
    from app.push.device_policy import dev_pushes_enabled, device_allowed
    from app.push.preferences import province_event_preference_key
    allow_dev = await dev_pushes_enabled()
    for device in devices:
        if not device_allowed(device, allow_dev):
            continue
        allowed = external_push and _prefs_allow(
            device["notification_prefs"],
            event_type,
            preference_keys=preference_keys,
        )
        delivery_status = "pending" if allowed else "suppressed"
        await database.execute(
            pg_insert(province_match_notifications)
            .values(
                event_id=int(event_id),
                installation_id=device["installation_id"],
                judge_id=_str(device["judge_id"]),
                title=title,
                body=body,
                data_json={**data, "judgeId": _str(device["judge_id"])},
                status=delivery_status,
                last_error=(
                    None
                    if allowed
                    else (
                        "informational event (in-app only)"
                        if not external_push
                        else "notificationTypes."
                        + ",".join(preference_keys or [province_event_preference_key(event_type)])
                        + " disabled"
                    )
                ),
            )
            .on_conflict_do_nothing(
                constraint="uq_province_match_notification_event_installation"
            )
        )
    from app.mentoring_notifications import enqueue
    await enqueue(int(event_id), previous_state)
    return 1


async def _fetch_public_details(
    client: AsyncClient,
    match_id: str,
    *,
    timeout: float = 30.0,
    retries: Optional[int] = None,
) -> Optional[Dict[str, Any]]:
    # `timeout` i `retries` z zewnatrz: monitorowi wolno czekac pol minuty i
    # probowac trzy razy, ale gielda pyta tym samym API przy OTWARTYM ekranie
    # sedziego i dostaje krotsza smycz. Domyslne wartosci to dotychczasowe.
    if retries is None:
        retries = max(0, int(os.getenv("ZPRP_MATCH_MONITOR_DETAIL_RETRIES", "2")))
    retries = max(0, int(retries))
    url = await details_url(match_id)
    for attempt in range(retries + 1):
        try:
            response = await client.get(url, timeout=timeout)
            if response.status_code in (408, 425, 429, 500, 502, 503, 504) and attempt < retries:
                await asyncio.sleep(0.4 * (2**attempt))
                continue
            response.raise_for_status()
            payload = response.json()
            if isinstance(payload, dict):
                return payload
            # Drugi ksztalt tej samej odpowiedzi: swiezy mecz bez danych
            # protokolu wraca GOLA LISTA `[[{...}]]` zamiast `{"0": [...]}`
            # (patrz IIM4/1 sezonu 2026/2027). Odrzucanie jej znaczylo, ze
            # takim meczom nigdy nie dochodzily numery sedziow ani status
            # protokolu. `[null]` to z kolei "nic nie mam" - zostaje None.
            if (
                isinstance(payload, list)
                and payload
                and isinstance(payload[0], list)
            ):
                return {"0": payload[0]}
            return None
        except Exception:
            if attempt >= retries:
                return None
            await asyncio.sleep(0.4 * (2**attempt))
    return None


async def _fetch_details_many(client: AsyncClient, items: Dict[str, Dict[str, Any]]) -> Dict[str, Dict[str, Any]]:
    limit = max(1, int(os.getenv("ZPRP_MATCH_MONITOR_DETAIL_CONCURRENCY", "6")))
    semaphore = asyncio.Semaphore(limit)
    output: Dict[str, Dict[str, Any]] = {}

    async def one(match_id: str, base: Dict[str, Any]) -> None:
        async with semaphore:
            requested_at = _now().isoformat()
            payload = await _fetch_public_details(client, match_id)
        state = _api_to_state(payload or {}, base)
        if state:
            state["_observed_at"] = requested_at
            output[match_id] = state

    await asyncio.gather(*(one(match_id, base) for match_id, base in items.items()))
    return output


async def _upsert_match(
    province: str,
    match_id: str,
    state: Dict[str, Any],
    deep: bool,
    *,
    seen_in_schedule: bool = True,
    notify_new_assignments: bool = False,
) -> tuple[bool, int]:
    """Zapisuje stan meczu i wysyla powiadomienia o tym, co sie zmienilo.

    `seen_in_schedule=False` ustawiaja przebiegi publiczne (hot/warm). One pytaja
    o KONKRETNE identyfikatory, wiec fakt, ze API odpowiedzialo, nie znaczy, ze
    mecz nadal wisi w terminarzu wojewodztwa. Gdyby zerowaly `missing_full_runs`,
    mecz przeniesiony do innego okregu nigdy by u nas nie wygasl - pelny przebieg
    liczylby jego nieobecnosc od zera po kazdym szybkim odpytaniu.
    """
    now = _now()
    old_row = await database.fetch_one(
        select(province_matches).where(
            and_(province_matches.c.province == province, province_matches.c.match_id == match_id)
        )
    )
    if old_row:
        previous = state_dict(old_row["state_json"])
        # Migawka z prywatnej listy bywa częściowa. Zachowujemy pola,
        # których to źródło nie zwróciło (w tym status protokołu).
        from app.match_snapshot_guard import merge_observation

        state = merge_observation(previous, state)
    new_fp = fingerprint(state)
    approved = _str(state.get("protocol_status")) == "approved"
    values = {
        "season": _str(state.get("season")) or None,
        "match_at": parse_match_at(state.get("data_fakt") or state.get("data_prop")),
        "match_code": _str(state.get("RozgrywkiCode")) or None,
        "state_json": state,
        "fingerprint": new_fp,
        "approved": approved,
        "last_seen_at": now,
        "updated_at": now,
        **({"active": True, "missing_full_runs": 0} if seen_in_schedule else {}),
        **({"last_deep_checked_at": now} if deep else {}),
    }
    if (not old_row or old_row["fingerprint"] != new_fp
            or state_dict(old_row["state_json"]).get("assignment_controls") != state.get("assignment_controls")):
        # Obsada 2.0: nowy albo zmieniony mecz - gotowy stan panelu do przebudowy.
        from app.assignment_board_cache import bump

        bump(province)
    if not old_row:
        await database.execute(insert(province_matches).values(province=province, match_id=match_id, **values))
        if deep:
            from app.settlement_live import sync_match

            await sync_match(province, match_id)
        assignment_events = (
            await _sync_assignments_from_state(
                province,
                match_id,
                state,
                notify=notify_new_assignments,
            )
            if deep
            else 0
        )
        from app.mentoring_notifications import enqueue_recent_assignments
        await enqueue_recent_assignments(province, match_id)
        return True, assignment_events
    old = state_dict(old_row["state_json"])
    from app.match_snapshot_guard import explicit_removals

    removed_ids = explicit_removals(old, state) if deep else set()
    await database.execute(
        update(province_matches)
        .where(and_(province_matches.c.province == province, province_matches.c.match_id == match_id))
        .values(**values)
    )
    if old_row["fingerprint"] != new_fp:
        # Obsada na zywo: dziennik zmian obsady i terminu. Zaczep nie rzuca.
        try:
            from app.obsada_view import record_changes

            await record_changes(province, match_id, old, state, old_row["match_at"], values["match_at"])
        except Exception:  # noqa: BLE001 - monitor nie moze na tym paść
            logger.debug("obsada changes hook skipped", exc_info=True)
    if old_row["fingerprint"] != new_fp or removed_ids:
        from app.settlement_live import sync_match

        await sync_match(province, match_id, previous_state=old)
    assignment_events = (
        await _sync_assignments_from_state(
            province, match_id, state, notify=True
        )
        if deep
        else 0
    )
    if removed_ids:
        # A numeric replacement (including ZPRP's explicit zero) is evidence of
        # removal. Missing/blank fields still use the conservative two-pass rule.
        removed_rows = await database.fetch_all(update(province_match_judges).where(
            province_match_judges.c.province == province,
            province_match_judges.c.match_id == match_id,
            province_match_judges.c.judge_id.in_(removed_ids),
            province_match_judges.c.active.is_(True),
        ).values(active=False, missing_runs=2, updated_at=now).returning(province_match_judges.c.judge_id))
        if removed_rows:
            await _notify_mentor_pairs(province, match_id)
        if values["match_at"] is None or values["match_at"] > now:
            for removed_row in removed_rows:
                removed_id = _str(removed_row["judge_id"])
                assignment_events += await _create_event(province, match_id,
                    _str(state.get("RozgrywkiCode")), "assignment_removed",
                    f"Usunięto Twój mecz {_str(state.get('RozgrywkiCode'))}", [removed_id],
                    new_fp + f":{removed_id}:{old_row['updated_at']}")
    from app.mentoring_notifications import enqueue_recent_assignments
    await enqueue_recent_assignments(province, match_id)
    if old_row["fingerprint"] == new_fp:
        return False, assignment_events
    if old_row["match_at"] != values["match_at"]:
        # Powiadomienia okręgu z Obsady: zmiana terminu może zrobić komuś
        # z obsady kolizję. Zaczep niczego nie blokuje - zakłada zadanie
        # w tle, a pętla co 15 minut i tak porówna terminy sama.
        try:
            from app.district_alerts import note_match_moved

            note_match_moved(province, match_id)
        except Exception:  # noqa: BLE001 - monitor nie może na tym paść
            logger.debug("district alerts hook skipped", exc_info=True)
    targets = await _target_judges(province, match_id)
    created = assignment_events
    for event in build_change_events(old, state, now=now):
        created += await _create_event(
            province,
            match_id,
            _str(state.get("RozgrywkiCode")),
            event["event_type"],
            event["body"],
            targets,
            new_fp,
            previous_state=old,
            priority=event.get("priority", "important"),
            external_push=bool(event.get("external_push", True)),
            changed_fields=event.get("changed_fields"),
            change_types=event.get("change_types"),
            preference_keys=event.get("preference_keys"),
            match_at=event.get("match_at"),
            only_judge_ids=event.get("only_judge_ids"),
        )
    return False, created


async def _upsert_assignment(
    province: str,
    match_id: str,
    judge_id: str,
    season: str,
    notify: bool,
    state: Dict[str, Any],
    note: str = "",
) -> int:
    """`note` - dopisek ręcznej obsady (np. krótki odstęp do drugiego meczu)."""
    now = _now()
    existing = await database.fetch_one(
        select(province_match_judges).where(
            and_(
                province_match_judges.c.province == province,
                province_match_judges.c.match_id == match_id,
                province_match_judges.c.judge_id == judge_id,
            )
        )
    )
    await database.execute(
        pg_insert(province_match_judges)
        .values(
            province=province,
            match_id=match_id,
            judge_id=judge_id,
            season=season or None,
            active=True,
            missing_runs=0,
            first_seen_at=now,
            last_seen_at=now,
            updated_at=now,
        )
        .on_conflict_do_update(
            index_elements=[
                province_match_judges.c.province,
                province_match_judges.c.match_id,
                province_match_judges.c.judge_id,
            ],
            set_={"season": season or None, "active": True, "missing_runs": 0, "last_seen_at": now, "updated_at": now},
        )
    )
    match_at = parse_match_at(state.get("data_fakt") or state.get("data_prop"))
    is_future = match_at is None or match_at > now
    if notify and is_future and (not existing or not existing["active"]):
        code = _str(state.get("RozgrywkiCode"))
        details = _match_details(state)
        return await _create_event(
            province,
            match_id,
            code,
            "match_added",
            f"Dodano nowy mecz {code}" + (f" • {details}" if details else "") + (f" • {note}" if note else ""),
            [judge_id],
            # Re-adding the same judge is a new assignment cycle even when the
            # match returned to exactly the same lineup. Do not revive an old push.
            fingerprint(state) + f":{judge_id}:{existing['updated_at'] if existing else 'first'}",
        )
    return 0


async def _sync_assignments_from_state(
    province: str,
    match_id: str,
    state: Dict[str, Any],
    *,
    notify: bool,
) -> int:
    """Dopisz cały skład meczu, a nie tylko właściciela odpytywanej listy.

    Nie wygaszamy tu nieobecnych numerów: zdarzają się odpowiedzi częściowe.
    Usunięcia nadal potwierdza prywatna lista sędziego. Pełne szczegóły służą
    tu do bezpiecznego uzupełniania brakujących partnerów.
    """
    created = 0
    season = _str(state.get("season"))
    for judge_id in _crew_judge_ids(state):
        created += await _upsert_assignment(
            province,
            match_id,
            judge_id,
            season,
            notify,
            state,
        )
    return created


async def _mark_missing_assignments(province: str, judge_id: str, seen_ids: set[str]) -> int:
    cutoff = _now() - timedelta(days=31)
    rows = await database.fetch_all(
        select(
            province_match_judges,
            province_matches.c.match_code,
            province_matches.c.fingerprint,
            province_matches.c.match_at,
        )
        .select_from(
            province_match_judges.join(
                province_matches,
                and_(
                    province_match_judges.c.province == province_matches.c.province,
                    province_match_judges.c.match_id == province_matches.c.match_id,
                ),
            )
        )
        .where(province_match_judges.c.province == province)
        .where(province_match_judges.c.judge_id == judge_id)
        .where(province_match_judges.c.active.is_(True))
        .where(province_matches.c.approved.is_(False))
        .where((province_matches.c.match_at.is_(None)) | (province_matches.c.match_at >= cutoff))
    )
    created = 0
    for row in rows:
        match_id = _str(row["match_id"])
        if match_id in seen_ids:
            continue
        missing = int(row["missing_runs"] or 0) + 1
        active = missing < 2
        await database.execute(
            update(province_match_judges)
            .where(
                and_(
                    province_match_judges.c.province == province,
                    province_match_judges.c.match_id == match_id,
                    province_match_judges.c.judge_id == judge_id,
                )
            )
            .values(missing_runs=missing, active=active, updated_at=_now())
        )
        if not active:
            from app.push.scheduler import cancel_pending_match_reminders

            await cancel_pending_match_reminders([judge_id], match_id, _str(row["match_code"]))
            await _notify_mentor_pairs(province, match_id)
        match_at = row["match_at"]
        if not active and (match_at is None or match_at > _now()):
            code = _str(row["match_code"])
            created += await _create_event(
                province,
                match_id,
                code,
                "assignment_removed",
                f"Usunięto Twój mecz {code}",
                [judge_id],
                _str(row["fingerprint"]),
            )
    return created


async def _notify_mentor_pairs(province: str, match_id: str, extra_ids: Any = ()) -> None:
    """Mecz zdjęty z obsady: zrzuć karty pary w panelu Mentora i podbij `rev` (lista odświeża się od razu). Nigdy nie rzuca."""
    try:
        found = await database.fetch_all(
            select(province_match_judges.c.judge_id)
            .where(province_match_judges.c.province == province)
            .where(province_match_judges.c.match_id == match_id)
        )
        ids = {_str(r["judge_id"]) for r in found} | {_str(i) for i in extra_ids}
        from app.shared_match_pair import refresh_pairs

        await refresh_pairs(sorted(i for i in ids if i), "", match_id)
    except Exception:  # noqa: BLE001 - panel Mentora nie zatrzymuje monitora
        logger.warning("monitor: odświeżenie par Mentora nieudane", exc_info=True)


async def _province_has_baseline(province: str) -> bool:
    value = await database.fetch_val(
        select(func.count()).select_from(province_matches).where(province_matches.c.province == province)
    )
    return int(value or 0) > 0


async def _run_light(province: str, username: str, password: str) -> Dict[str, int]:
    judge_ids = await _active_judge_ids(province)
    if not judge_ids:
        return {"matches_seen": 0, "details_fetched": 0, "events_created": 0}
    settings = get_settings()
    baseline = await _province_has_baseline(province)
    matches_seen = details_fetched = events_created = 0
    from app.mentoring_notifications import monitored_judges, baseline_seen
    from app.mentoring_rules import season_bounds
    mentored = set(await monitored_judges(province))
    season_start, season_end = season_bounds()
    async with AsyncClient(base_url=settings.ZPRP_BASE_URL, follow_redirects=True, timeout=60.0) as private_client, AsyncClient(follow_redirects=True) as public_client:
        cookies = await _login_zprp_and_get_cookies(private_client, username, password)
        for judge_id in judge_ids:
            path = _build_judge_matches_path(judge_id, None)
            requested_at = _now().isoformat()
            _, html = await fetch_with_correct_encoding(private_client, path, method="GET", cookies=cookies)
            parsed = await asyncio.to_thread(_parse_match_rows_from_soup, await asyncio.to_thread(BeautifulSoup, html, "html.parser"))
            seen_ids: set[str] = set()
            candidates: Dict[str, Dict[str, Any]] = {}
            for item in (parsed.get("matches") or {}).values():
                match_id = _str(item.get("IdZawody"))
                if not match_id or not match_id.isdigit():
                    continue
                state = _private_to_state(item)
                state["_observed_at"] = requested_at
                old = await database.fetch_one(
                    select(
                        province_matches.c.fingerprint,
                        province_matches.c.approved,
                        province_matches.c.state_json,
                    ).where(
                        and_(province_matches.c.province == province, province_matches.c.match_id == match_id)
                    )
                )
                old_state = state_dict(old["state_json"]) if old else {}
                old_approved_needs_assessment = bool(
                    old
                    and old["approved"]
                    and (
                        not is_blank_name(old_state.get("NrSedzia_delegat_nazwisko"))
                        or not is_blank_name(old_state.get("NrSedzia_delegat2_nazwisko"))
                    )
                    # Stary PDF nie konczy obserwacji. Ocena publikowana jest
                    # dzis jako formularz `ocena2`, ktory moze pojawic sie obok
                    # PDF-u dopiero po zatwierdzeniu protokolu.
                    and "ocena2" not in _str(old_state.get("delegate_note")).lower()
                )
                match_at = parse_match_at(state.get("data_fakt"))
                needs_mentoring_history = judge_id in mentored and match_at and season_start <= match_at < season_end and (not old or not old_state.get("NrSedzia_pierwszy") or not old_state.get("NrSedzia_drugi"))
                if not needs_mentoring_history and not old_approved_needs_assessment and not is_eligible_for_refresh(
                    state, bool(old and old["approved"])
                ):
                    continue
                seen_ids.add(match_id)
                matches_seen += 1
                if needs_mentoring_history or not old or _projection_changed(old_state, state, LIGHT_FIELDS):
                    candidates[match_id] = state
                else:
                    await database.execute(
                        update(province_matches)
                        .where(and_(province_matches.c.province == province, province_matches.c.match_id == match_id))
                        .values(last_seen_at=_now(), active=True, missing_full_runs=0)
                    )
                events_created += await _upsert_assignment(
                    province, match_id, judge_id, _str(state.get("season")), baseline, state
                )
            deep_states = await _fetch_details_many(public_client, candidates)
            details_fetched += len(deep_states)
            for match_id, shallow in candidates.items():
                chosen = deep_states.get(match_id)
                if chosen is None:
                    old = await database.fetch_one(
                        select(province_matches.c.state_json).where(
                            and_(province_matches.c.province == province, province_matches.c.match_id == match_id)
                        )
                    )
                    chosen = _merge_partial_state(state_dict(old["state_json"]) if old else None, shallow)
                _, created = await _upsert_match(province, match_id, chosen, match_id in deep_states)
                events_created += created
            events_created += await _mark_missing_assignments(province, judge_id, seen_ids)
            await baseline_seen(judge_id)
    return {"matches_seen": matches_seen, "details_fetched": details_fetched, "events_created": events_created}


async def _public_window_states(
    province: str, since: datetime, until: datetime, limit: int
) -> Dict[str, Dict[str, Any]]:
    """Mecze, o ktore warto pytac publiczne API w tym oknie czasu.

    Dwa zawezenia, oba swiadome:

    * tylko mecze, przy ktorych stoi CZYNNY sedzia z naszego wojewodztwa - to
      jedyni ludzie, do ktorych i tak poszloby powiadomienie, a odpytywanie
      reszty terminarza byloby obciazaniem cudzego serwera bez adresata;
    * tylko mecze niezatwierdzone - po zatwierdzeniu protokolu nic sie w nich
      juz nie zmieni, a `is_eligible_for_refresh` mowi to samo.

    Zwraca stan ZAPISANY, bo to on jest podstawa scalania: odpowiedz publicznego
    API nadpisuje wylacznie pola, ktore naprawde przyslala.
    """
    # „Stoi przy nim czynny sedzia" to WARUNEK, a nie zrodlo kolumn - stad
    # EXISTS zamiast zlaczenia.
    #
    # Wczesniej bylo tu zlaczenie z `province_match_judges`, ktore mnozylo
    # wiersze (kilku sedziow przy jednym meczu), wiec trzeba bylo dolozyc
    # `DISTINCT`. A Postgres na `SELECT DISTINCT` wymaga, zeby KAZDE wyrazenie
    # z `ORDER BY` stalo w liscie kolumn - `match_at` tam nie stalo i zapytanie
    # wywracalo sie za kazdym razem:
    #
    #   asyncpg.exceptions.InvalidColumnReferenceError: for SELECT DISTINCT,
    #   ORDER BY expressions must appear in select list
    #
    # Czyli szybki przebieg publiczny (`hot`/`warm`) nie odpytal ani jednego
    # meczu. EXISTS nie mnozy wierszy, wiec `DISTINCT` znika razem z problemem,
    # a sortowanie po godzinie meczu zostaje.
    stoi_przy_nim_czynny_sedzia = (
        select(province_match_judges.c.match_id)
        .where(province_match_judges.c.province == province_matches.c.province)
        .where(province_match_judges.c.match_id == province_matches.c.match_id)
        .where(province_match_judges.c.active.is_(True))
        .exists()
    )
    rows = await database.fetch_all(
        select(
            province_matches.c.match_id,
            province_matches.c.state_json,
            province_matches.c.approved,
        )
        .where(province_matches.c.province == province)
        .where(province_matches.c.active.is_(True))
        .where(province_matches.c.approved.is_(False))
        .where(stoi_przy_nim_czynny_sedzia)
        .where(province_matches.c.match_at.is_not(None))
        .where(province_matches.c.match_at >= since)
        .where(province_matches.c.match_at < until)
        .order_by(province_matches.c.match_at.asc())
        .limit(limit)
    )
    now = _now()
    out: Dict[str, Dict[str, Any]] = {}
    for row in rows:
        state = state_dict(row["state_json"])
        if not is_eligible_for_refresh(state, bool(row["approved"]), now):
            continue
        out[_str(row["match_id"])] = state
    return out


async def _approved_status_states(
    province: str,
    limit: int,
) -> Dict[str, Dict[str, Any]]:
    """Zatwierdzone mecze z ostatnich 31 dni do rzadkiego sprawdzenia statusu.

    Nie dokładamy ich do pięciominutowego przebiegu hot. Osobna, godzinna
    pętla wykrywa cofnięcie zatwierdzenia bez ponownego uruchamiania
    hałaśliwych zmian pomeczowych. Oceny delegata NIE wykrywa: publiczne API
    nie zwraca linku `ocena2`, a komórka „Ocena" w liście meczów widzianej kontem
    komisji jest pusta. Powiadomienie o ocenie powstaje, gdy serwer pierwszy raz
    przyjmie arkusz od sędziego (`app/delegate_evaluation_notice.py`).
    """
    now = _now()
    active_assignment = (
        select(province_match_judges.c.match_id)
        .where(province_match_judges.c.province == province_matches.c.province)
        .where(province_match_judges.c.match_id == province_matches.c.match_id)
        .where(province_match_judges.c.active.is_(True))
        .exists()
    )
    rows = await database.fetch_all(
        select(province_matches.c.match_id, province_matches.c.state_json)
        .where(province_matches.c.province == province)
        .where(province_matches.c.active.is_(True))
        .where(province_matches.c.approved.is_(True))
        .where(active_assignment)
        .where(province_matches.c.match_at.is_not(None))
        .where(province_matches.c.match_at >= now - timedelta(days=31))
        .where(province_matches.c.match_at <= now + timedelta(days=1))
        .order_by(province_matches.c.match_at.desc())
        .limit(limit)
    )
    return {
        _str(row["match_id"]): state_dict(row["state_json"])
        for row in rows
        if _str(row["match_id"])
    }


async def _run_approved_status(province: str) -> Dict[str, int]:
    known = await _approved_status_states(province, _PUBLIC_LIMIT)
    if not known:
        return {"matches_seen": 0, "details_fetched": 0, "events_created": 0}
    async with AsyncClient(follow_redirects=True) as public_client:
        fresh = await _fetch_details_many(public_client, known)
    events_created = 0
    for match_id, state in fresh.items():
        _, created = await _upsert_match(
            province,
            match_id,
            state,
            True,
            seen_in_schedule=False,
        )
        events_created += created
    return {
        "matches_seen": len(known),
        "details_fetched": len(fresh),
        "events_created": events_created,
    }


async def _run_public(province: str, mode: str) -> Dict[str, int]:
    """Szybki przebieg BEZ LOGOWANIA - publiczne API po znanych numerach meczow.

    To jest sedno trzech predkosci. Lekki przebieg musi sie zalogowac do bazy
    zwiazku i przejsc liste meczow KAZDEGO sedziego z osobna, wiec jego koszt
    rosnie z liczba sedziow, a nie meczow. Tutaj pytamy wprost o identyfikatory,
    ktore juz znamy, publicznym API bez sesji i bez ciasteczek - dziesiec razy
    taniej i bez ryzyka, ze wygasla sesja wstrzyma powiadomienia.

    Czego ten przebieg NIE robi: nie wykrywa meczow, o ktorych jeszcze nie wiemy,
    i nie prowadzi tabeli przypisan sedziow. Nowy mecz w terminarzu znajdzie
    dopiero pelny przebieg - i to jest przyjeta cena, bo mecz dopisany na
    przyszly miesiac moze poczekac godziny, a zmiana terminu meczu za trzy dni
    nie moze.

    DOPISANIE SEDZIEGO do meczu, ktory juz znamy, lapie sie tutaj, bo obsada
    jest w odpowiedzi publicznego API. To najpilniejszy przypadek i zostaje
    szybki.
    """
    now = _now()
    if mode == "hot":
        since = now - timedelta(days=_HOT_PAST_DAYS)
        until = now + timedelta(days=_HOT_DAYS)
    else:
        since = now + timedelta(days=_HOT_DAYS)
        until = now + timedelta(days=_WARM_DAYS)

    known = await _public_window_states(province, since, until, _PUBLIC_LIMIT)
    if not known:
        return {"matches_seen": 0, "details_fetched": 0, "events_created": 0}

    async with AsyncClient(follow_redirects=True) as public_client:
        fresh = await _fetch_details_many(public_client, known)

    events = 0
    for match_id, state in fresh.items():
        # `seen_in_schedule=False`: odpowiedz API nie jest dowodem, ze mecz
        # nadal nalezy do terminarza tego wojewodztwa.
        _, created = await _upsert_match(
            province, match_id, state, True, seen_in_schedule=False
        )
        events += created
    return {
        "matches_seen": len(known),
        "details_fetched": len(fresh),
        "events_created": events,
    }


async def _scrape_full_schedule(client: AsyncClient, cookies: Dict[str, str]) -> Dict[str, Dict[str, Any]]:
    _, html0 = await fetch_with_correct_encoding(client, "/index.php?a=terminarz", method="GET", cookies=cookies)
    soup0 = await asyncio.to_thread(BeautifulSoup, html0, "html.parser")
    seasons = _parse_select_options(soup0.find("select", attrs={"name": "Filtr_sezon"}))
    season = _pick_season_id(seasons, None)
    cats = [x for x in _parse_select_options(soup0.find("select", attrs={"name": "Filtr_kategoria"})) if x[0] and x[0] != "0"]
    if not cats:
        raise RuntimeError("ZPRP full sync returned no categories")
    output: Dict[str, Dict[str, Any]] = {}
    for cat_value, cat_label, _ in cats:
        path_cat = "/index.php?" + urlencode({"a": "terminarz", "Filtr_sezon": season, "Filtr_kategoria": cat_value, "IdRundy": "ALL"})
        _, html_cat = await fetch_with_correct_encoding(client, path_cat, method="GET", cookies=cookies)
        soup_cat = await asyncio.to_thread(BeautifulSoup, html_cat, "html.parser")
        competitions = [x for x in _parse_select_options(soup_cat.find("select", attrs={"name": "IdRozgr"})) if x[0] and x[0] != "0"]
        for competition, _, _ in competitions:
            path = "/index.php?" + urlencode({"a": "terminarz", "Filtr_sezon": season, "Filtr_kategoria": cat_value, "IdRozgr": competition, "IdRundy": "ALL"})
            requested_at = _now().isoformat()
            _, html = await fetch_with_correct_encoding(client, path, method="GET", cookies=cookies)
            parsed = await asyncio.to_thread(_parse_matches_table, html, context_prefix=f"{season}|{cat_value}|{competition}")
            for match_id, item in parsed.items():
                if _str(item.get("IdZawody")).isdigit():
                    output[_str(item.get("IdZawody"))] = {**_schedule_to_state(item), "_observed_at": requested_at}
    return output


async def _mark_missing_full_matches(province: str, seen_ids: set[str]) -> int:
    cutoff = _now() - timedelta(days=31)
    # Terminarz wojewodztwa NIE jest jedynym zrodlem prawdy o tym, co zyje.
    # Prywatne listy sedziow wnosza mecze, ktorych terminarz w ogole nie
    # pokazuje - okreg potrafi obsadzac rozgrywki spoza wlasnej siatki
    # (powierzona grupa II ligi, turniej centralny). Taki mecz lekki przebieg
    # widzi co kilkanascie minut, a pelny NIGDY - i po dwoch pelnych
    # przebiegach gasl z falszywym powiadomieniem "Usunieto Twoj mecz",
    # znikajac przy tym z gieldy. Nieobecnosc liczymy wiec tylko meczom,
    # ktorych OD DAWNA nie widzial zaden przebieg.
    fresh_floor = _now() - timedelta(hours=_FULL_MISS_GRACE_HOURS)
    rows = await database.fetch_all(
        select(province_matches)
        .where(province_matches.c.province == province)
        .where(province_matches.c.active.is_(True))
        .where(province_matches.c.approved.is_(False))
        .where((province_matches.c.match_at.is_(None)) | (province_matches.c.match_at >= cutoff))
    )
    created = 0
    for row in rows:
        match_id = _str(row["match_id"])
        if match_id in seen_ids:
            continue
        last_seen = row["last_seen_at"]
        if last_seen is not None and last_seen >= fresh_floor:
            continue
        missing = int(row["missing_full_runs"] or 0) + 1
        active = missing < 2
        match_at = row["match_at"]
        if not active:
            # Obsada 2.0: mecz znika z terminarza - gotowy stan panelu do przebudowy.
            from app.assignment_board_cache import bump

            bump(province)
        await database.execute(
            update(province_matches)
            .where(and_(province_matches.c.province == province, province_matches.c.match_id == match_id))
            .values(missing_full_runs=missing, active=active, updated_at=_now())
        )
        if not active:
            await _notify_mentor_pairs(province, match_id)
        if not active and (match_at is None or match_at > _now()):
            targets = await _target_judges(province, match_id)
            created += await _create_event(
                province,
                match_id,
                _str(row["match_code"]),
                "match_removed",
                f"Usunięto Twój mecz {_str(row['match_code'])}",
                targets,
                _str(row["fingerprint"]),
            )
    return created


async def _run_full(province: str, username: str, password: str) -> Dict[str, int]:
    settings = get_settings()
    baseline = await _province_has_baseline(province)
    async with AsyncClient(base_url=settings.ZPRP_BASE_URL, follow_redirects=True, timeout=60.0) as private_client, AsyncClient(follow_redirects=True) as public_client:
        cookies = await _login_zprp_and_get_cookies(private_client, username, password)
        schedule = await _scrape_full_schedule(private_client, cookies)
        if baseline and not schedule:
            # Pusty wynik przy istniejącej bazie jest znacznie częściej zmianą
            # HTML/błędem źródła niż faktycznym usunięciem całego województwa.
            raise RuntimeError("ZPRP full sync returned an empty schedule for an existing province")
        eligible: Dict[str, Dict[str, Any]] = {}
        seen_ids: set[str] = set()
        for match_id, state in schedule.items():
            old = await database.fetch_one(
                select(province_matches.c.approved).where(
                    and_(province_matches.c.province == province, province_matches.c.match_id == match_id)
                )
            )
            if not is_eligible_for_refresh(state, bool(old and old["approved"])):
                continue
            seen_ids.add(match_id)
            eligible[match_id] = state
        deep_states = await _fetch_details_many(public_client, eligible)
        events_created = 0
        for match_id, shallow in eligible.items():
            chosen = deep_states.get(match_id)
            if chosen is None:
                old = await database.fetch_one(
                    select(province_matches.c.state_json).where(
                        and_(province_matches.c.province == province, province_matches.c.match_id == match_id)
                    )
                )
                chosen = _merge_partial_state(state_dict(old["state_json"]) if old else None, shallow)
            _, created = await _upsert_match(
                province,
                match_id,
                chosen,
                match_id in deep_states,
                notify_new_assignments=baseline,
            )
            events_created += created if baseline else 0
        events_created += await _mark_missing_full_matches(province, seen_ids)
        return {
            "matches_seen": len(eligible),
            "details_fetched": len(deep_states),
            "events_created": events_created,
        }


async def _claim_run(province: str, mode: str, interval_seconds: int) -> Optional[int]:
    slot = int(_now().timestamp()) // interval_seconds
    cycle_key = f"{province}:{mode}:{slot}"
    stmt = (
        pg_insert(province_match_sync_runs)
        .values(province=province, mode=mode, cycle_key=cycle_key, status="running")
        .on_conflict_do_nothing(index_elements=[province_match_sync_runs.c.cycle_key])
        .returning(province_match_sync_runs.c.id)
    )
    run_id = await database.fetch_val(stmt)
    return int(run_id) if run_id else None


async def _acquire_province_lease(province: str, holder: str, max_wait_seconds: int) -> bool:
    deadline = asyncio.get_running_loop().time() + max_wait_seconds
    while True:
        now = _now()
        stmt = (
            pg_insert(province_match_sync_leases)
            .values(
                province=province,
                holder=holder,
                locked_until=now + timedelta(minutes=3),
                updated_at=now,
            )
            .on_conflict_do_update(
                index_elements=[province_match_sync_leases.c.province],
                set_={
                    "holder": holder,
                    "locked_until": now + timedelta(minutes=3),
                    "updated_at": now,
                },
                where=province_match_sync_leases.c.locked_until < now,
            )
            .returning(province_match_sync_leases.c.holder)
        )
        acquired = await database.fetch_val(stmt)
        if acquired == holder:
            return True
        if asyncio.get_running_loop().time() >= deadline:
            return False
        await asyncio.sleep(5)


async def _heartbeat_province_lease(province: str, holder: str) -> None:
    while True:
        await asyncio.sleep(60)
        await database.execute(
            update(province_match_sync_leases)
            .where(province_match_sync_leases.c.province == province)
            .where(province_match_sync_leases.c.holder == holder)
            .values(locked_until=_now() + timedelta(minutes=3), updated_at=_now())
        )


async def _release_province_lease(province: str, holder: str) -> None:
    await database.execute(
        delete(province_match_sync_leases)
        .where(province_match_sync_leases.c.province == province)
        .where(province_match_sync_leases.c.holder == holder)
    )


async def _execute_run(province: str, credentials: tuple[str, str], mode: str, interval: int) -> None:
    holder = f"{mode}:{uuid.uuid4().hex}"
    # Szybkie przebiegi NIE stoja w kolejce. Gdy wojewodztwo jest akurat zajete
    # pelnym crawlem, hot pomija cykl i wroci za piec minut - czekanie
    # zbudowaloby ogon przebiegow, ktore i tak pytaja o to samo.
    if mode in ("hot", "warm", "status"):
        max_wait = 20
    elif mode == "light":
        max_wait = 60
    else:
        max_wait = min(900, interval)
    if not await _acquire_province_lease(province, holder, max_wait):
        return
    run_id = await _claim_run(province, mode, interval)
    if not run_id:
        await _release_province_lease(province, holder)
        return
    heartbeat = asyncio.create_task(_heartbeat_province_lease(province, holder))
    try:
        if mode == "full":
            result = await _run_full(province, *credentials)
        elif mode in ("hot", "warm"):
            # Bez danych logowania - publiczne API po znanych identyfikatorach.
            result = await _run_public(province, mode)
        elif mode == "status":
            result = await _run_approved_status(province)
        else:
            result = await _run_light(province, *credentials)
        await database.execute(
            update(province_match_sync_runs)
            .where(province_match_sync_runs.c.id == run_id)
            .values(status="success", finished_at=_now(), **result)
        )
        logger.info("Province match sync %s/%s finished: %s", province, mode, result)
    except asyncio.CancelledError:
        raise
    except Exception as exc:
        logger.exception("Province match sync %s/%s failed", province, mode)
        await database.execute(
            update(province_match_sync_runs)
            .where(province_match_sync_runs.c.id == run_id)
            .values(status="failed", error=str(exc)[:1800], finished_at=_now())
        )
    finally:
        heartbeat.cancel()
        try:
            await heartbeat
        except asyncio.CancelledError:
            pass
        await _release_province_lease(province, holder)


async def run_province_match_monitor() -> None:
    if os.getenv("ZPRP_MATCH_MONITOR_ENABLED", "true").strip().lower() not in ("1", "true", "yes", "on"):
        logger.info("Province match monitor disabled")
        return
    # TRZY PREDKOSCI. Kazda odpowiada na inne pytanie i kosztuje co innego:
    #
    #   hot  - „czy cos sie zmienilo w meczu, ktory jest lada dzien". Publiczne
    #          API, bez logowania, tylko mecze z obsada z naszego wojewodztwa.
    #          Najczestszy i najtanszy.
    #   warm - to samo dla reszty sezonu. Rzadziej, bo mecz za dwa miesiace nie
    #          zmienia sie co kwadrans.
    #   light- jedyny przebieg, ktory prowadzi tabele przypisan sedziow. Musi
    #          sie logowac i chodzi po liscie meczow KAZDEGO sedziego, wiec jego
    #          koszt rosnie z liczba sedziow. Odkad zmiany wykrywa hot, jego
    #          zadaniem jest juz tylko utrzymanie przypisan.
    #   full - odkrywanie NOWYCH meczow i wygaszanie zniknietych. Najdrozszy,
    #          najrzadszy.
    hot_interval = max(120, int(os.getenv("ZPRP_MATCH_MONITOR_HOT_SECONDS", "300")))
    warm_interval = max(hot_interval, int(os.getenv("ZPRP_MATCH_MONITOR_WARM_SECONDS", "2700")))
    status_interval = max(900, int(os.getenv("ZPRP_MATCH_MONITOR_STATUS_SECONDS", "3600")))
    light_interval = max(300, int(os.getenv("ZPRP_MATCH_MONITOR_LIGHT_SECONDS", "900")))
    full_interval = max(light_interval, int(os.getenv("ZPRP_MATCH_MONITOR_FULL_SECONDS", "14400")))
    max_provinces = max(1, int(os.getenv("ZPRP_MATCH_MONITOR_PROVINCE_CONCURRENCY", "2")))
    full_concurrency = max(1, int(os.getenv("ZPRP_MATCH_MONITOR_FULL_PROVINCE_CONCURRENCY", "1")))
    public_concurrency = max(
        1, int(os.getenv("ZPRP_MATCH_MONITOR_PUBLIC_PROVINCE_CONCURRENCY", "3"))
    )

    async def mode_loop(mode: str, interval: int, concurrency: int, initial_delay: int = 0) -> None:
        if initial_delay:
            await asyncio.sleep(initial_delay)
        semaphore = asyncio.Semaphore(concurrency)
        while True:
            started = asyncio.get_running_loop().time()
            credentials = configured_provinces()

            async def one(province: str, creds: tuple[str, str]) -> None:
                async with semaphore:
                    await _execute_run(province, creds, mode, interval)

            try:
                await asyncio.gather(*(one(p, c) for p, c in credentials.items()))
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Province match monitor %s loop failed", mode)
            elapsed = asyncio.get_running_loop().time() - started
            await asyncio.sleep(max(1.0, interval - elapsed))

    # Pełny crawler nie blokuje lekkich sprawdzeń. Ma osobny, domyślnie
    # pojedynczy worker, więc nawet przy 16 województwach nie robi szturmu.
    #
    # Przebiegi publiczne startują z przesunięciem, żeby cztery pętle nie
    # ruszały w tej samej sekundzie po restarcie procesu.
    await asyncio.gather(
        mode_loop("hot", hot_interval, public_concurrency),
        mode_loop("warm", warm_interval, public_concurrency, initial_delay=45),
        mode_loop("status", status_interval, public_concurrency, initial_delay=75),
        mode_loop("light", light_interval, max_provinces, initial_delay=15),
        mode_loop("full", full_interval, full_concurrency, initial_delay=90),
    )
