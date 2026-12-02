"""
Rozliczenia i statystyki okregowe - warstwa HTTP.

Caly rachunek robi `settlement_engine`; tutaj tylko czytamy fakty z bazy,
dobieramy tabele stawek i oddajemy wynik. Zaden endpoint nie liczy kwoty na
wlasna reke - inaczej po miesiacu bylyby trzy rachunki zamiast jednego.
"""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
import calendar
import logging
import os
from datetime import date, datetime, timezone
from typing import Iterable, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import and_, func, select

from app import bomb_penalties as BPEN
from app import settlement_bombs as SB
from app import settlement_cache as SC
from app import settlement_engine as E
from app import settlement_buckets as B
from app import settlement_rates as R
from app import judge_season_load as L
from app import manual_people_rules as MP
from app.db import (
    central_rates,
    database,
    match_bombs,
    okreg_rates,
    province_module_config,
    province_judges,
    province_modules,
    province_match_overrides,
    province_settlement_judges,
    province_settlement_matches,
)
from app.province_settlement_sync import (
    last_run,
    module_enabled,
    refresh_province,
    start_run,
)
from app.settlement_names import fill_missing_names, judge_names
from app.settlement_names_rules import is_missing_name
from app.settlement_province import canonical, display, spellings
from app.settlement_runs import cooldown_left, run_is_active
from app.settlement_seasons import season_of
from app.season_rules import season_label_short, season_start_year
from app.settlement_club_scope import club_scope, club_scope_many
from app.settlement_money import money_sum
from app.deps import get_optional_jwt_payload
from app.access_control import require_app_admin
from app.province_panel_access import PANEL_SETTLEMENTS
from app.province_panel_guard import ensure_panel_write, panel_read_gate

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/province/settlements", tags=["province_settlements"])

# Każdy zapis do tabel, z których liczą się rozliczenia, unieważnia pamięć
# policzonych wyników (`settlement_cache`) - także zapis z modułu, który o niej
# nic nie wie (tabele stawek, deklaracje stolikowych w Obsadzie).
SC.install_write_hook(database)

#: Moduly wlaczane per okreg.
#:
#: `proel_table_write` nie ma nic wspolnego z rozliczeniami - mieszka tu, bo to
#: ta sama tabela `province_modules` i ten sam panel. Znaczy: stolikowi tego
#: okregu (sekretarz, mierzacy czas) moga wykonac akcje pomeczowe - zapis
#: danych, wynik, pelne dane, protokol PDF. ZATWIERDZENIE protokolu zostaje
#: przy sedziach boiskowych i delegacie, tego przelacznik NIE rusza
#: (`_require_approver` w `app/proel.py`).
MODULES = ("stats", "settlements", "tables", "proel_table_write")

#: Tyle najdluzej zestawienie czeka na nazwiska z obsad meczow (patrz
#: `settlement_names`). Co nie zdazy, dojdzie przy nastepnym otwarciu.
NAME_FILL_SECONDS = 6.0


def require_province(province: str) -> str:
    """
    Klucz naszych tabel (np. "SLASKIE") albo 400.

    Kazde wejscie tego modulu przechodzi tedy. Pierwsza wersja zapisywala
    wojewodztwo tak, jak przyslal je klient ("ŚLĄSKIE"), a pytala o "SLASKIE" -
    wlaczony modul odpowiadal wiec „wylaczony". Patrz `app/settlement_province.py`.
    """
    key = canonical(province)
    if not key:
        raise HTTPException(400, f"Nieznane województwo: {province}")
    return key

#: Skroty tablic rejestracyjnych - czesc numeru dokumentu (SL/01/2026/1).
PROVINCE_SHORT: dict[str, str] = {
    "DOLNOSLASKIE": "DS",
    "KUJAWSKOPOMORSKIE": "KP",
    "LUBELSKIE": "LU",
    "LUBUSKIE": "LB",
    "LODZKIE": "LD",
    "MALOPOLSKIE": "MA",
    "MAZOWIECKIE": "MZ",
    "OPOLSKIE": "OP",
    "PODKARPACKIE": "PK",
    "PODLASKIE": "PD",
    "POMORSKIE": "PM",
    "SLASKIE": "SL",
    "SWIETOKRZYSKIE": "SW",
    "WARMINSKOMAZURSKIE": "WM",
    "WIELKOPOLSKIE": "WP",
    "ZACHODNIOPOMORSKIE": "ZP",
}


def province_short(province: str) -> str:
    return PROVINCE_SHORT.get(R.province_key(province), R.province_key(province)[:2] or "XX")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def month_range(year: int, month: int) -> tuple[date, date]:
    if not 1 <= month <= 12:
        raise HTTPException(400, "Miesiąc poza zakresem")
    last = calendar.monthrange(year, month)[1]
    return date(year, month, 1), date(year, month, last)


async def settlement_range(
    province: str, year: int, month: int, period_id: Optional[str] = None
) -> tuple[date, date, Optional[dict]]:
    """Zakres własnego okresu albo zgodny wstecznie miesiąc kalendarzowy."""
    if not period_id:
        start, end = month_range(year, month)
        return start, end, None
    from app.province_settlement_periods import resolve_period

    item = await resolve_period(province, period_id)
    return date.fromisoformat(item["date_from"]), date.fromisoformat(item["date_to"]), item


async def _versions(province: str) -> tuple[list[dict], list[dict]]:
    central_rows = await database.fetch_all(
        select(central_rates).order_by(central_rates.c.id.asc())
    )
    province_rows = await database.fetch_all(
        select(okreg_rates)
        .where(okreg_rates.c.province.in_(spellings(province)))
        .order_by(okreg_rates.c.id.asc())
    )
    return [dict(r) for r in central_rows], [dict(r) for r in province_rows]


async def _judge_names(province: str) -> dict[str, str]:
    """
    Nazwiska do zestawienia - trzy zrodla, patrz `settlement_names`.

    ⚠ `province_judges` prowadzi czlowiek i potrafi nie miec kogos, kto ma
    obsady, albo miec zamiast nazwiska jego NUMER - wtedy w zestawieniu i na
    PDF stal goly „465". Taka dziure lata nazwisko z obsady meczu w API ZPRP.
    """
    return await judge_names(province)


async def _province_judge_ids(province: str) -> set[str]:
    """Numery należące do okręgu, bez globalnego katalogu `zprp_judges_seen`."""
    listed = await database.fetch_all(
        select(province_settlement_judges.c.judge_id).where(
            province_settlement_judges.c.province == province
        )
    )
    panel = await database.fetch_all(
        select(province_judges.c.judge_id).where(
            province_judges.c.province.in_(spellings(province))
        )
    )
    return {
        str(row["judge_id"] or "").strip()
        for row in [*listed, *panel]
        if str(row["judge_id"] or "").strip()
    }


async def _managed_prefixes(province: str) -> list[str]:
    """II ligi powierzone okregowi: nadpisanie z panelu albo katalog (IIM4, IIK4)."""
    from app.match_market_rules import managed_prefixes_for

    row = await database.fetch_one(
        select(province_module_config.c.managed_prefixes).where(
            province_module_config.c.province == province
        )
    )
    return managed_prefixes_for(province, row["managed_prefixes"] if row else None)


async def _active_bombs() -> list[SB.BombRef]:
    """Czynne bomby z Rejestru nieobecnosci - wszystkich okregow (tabela jest mala).

    Okreg bomby to okreg AUTORA (jego komisja prowadzi rejestr), a zglosic
    naszego sedziego moze ktos z innego okregu - dlatego nie filtrujemy tu
    po okregu, tylko po sedzim w `settlement_bombs.match_bombs`.
    """
    rows = [
        dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
        for row in await database.fetch_all(
            select(match_bombs).where(match_bombs.c.status == "active")
        )
    ]
    # Kara naliczana w sezonie (07.10.2026): kwota z skali okręgu wg kolejnej
    # bomby sędziego, chyba że ktoś wpisał ją ręcznie - ta sama droga, co w
    # rejestrze (`bomb_penalties`). Pula to właśnie te czynne bomby.
    pens = BPEN.effective_from_pool(rows, rows, await BPEN.load_scales())
    for row in rows:
        pen = pens.get(int(row["id"]))
        if pen is not None:
            row["penalty"] = pen.amount or 0
            row["penalty_ordinal"] = pen.ordinal
    return [SB.bomb_from_row(row) for row in rows]


async def _assignments(
    province: str,
    *,
    judge_ids: Optional[list[str]] = None,
) -> list[E.Assignment]:
    query = select(province_settlement_matches).where(
        and_(
            province_settlement_matches.c.province == province,
            province_settlement_matches.c.active.is_(True),
        )
    )
    if judge_ids:
        query = query.where(province_settlement_matches.c.judge_id.in_(judge_ids))
    # Zakres tniemy dopiero w silniku: mecz bez daty ma tam wlasna regule i
    # odsianie go tutaj zabraloby ja bezpowrotnie.
    rows = await database.fetch_all(query)

    # Reczne wyjatki na meczu - tu potrzebny jest tylko potrojny ryczałt
    # stolikowego. Jeden slownik na okreg, zamiast zapytania na mecz.
    marked = await database.fetch_all(
        select(province_match_overrides.c.match_key).where(
            and_(
                province_match_overrides.c.province == province,
                province_match_overrides.c.triple_table.is_(True),
            )
        )
    )
    triple_keys = {str(row["match_key"]) for row in marked}
    # Boiskowi II ligi powierzonej okregowi (IIM4/IIK4) - od sezonu 2026/2027
    # placi ich okreg (`settlement_rates.province_pays_field`, 06.10.2026).
    managed = await _managed_prefixes(province)

    out: list[E.Assignment] = []
    for index, row in enumerate(rows):
        if index and index % 300 == 0:
            await asyncio.sleep(0)  # tysiące wierszy: oddaj pętlę innym żądaniom
        role = R.canonical_role(row["role"])
        out.append(
            E.Assignment(
                match_key=str(row["match_key"]),
                judge_id=str(row["judge_id"]),
                match_at=row["match_at"],
                match_code=str(row["match_code"] or ""),
                role=role,
                origin=str(row["origin"] or "district"),
                city=str(row["city"] or ""),
                hall=str(row["hall"] or ""),
                home_city=str(row["home_city"] or ""),
                home_locked=(str(row["home_locked_doc"] or "") or None) if row["home_locked_at"] is not None else None,
                teams=str(row["teams"] or ""),
                round_text=row["round_text"],
                series_text=row["series_text"],
                distance_km=float(row["distance_km"]) if row["distance_km"] is not None else None,
                distance_source=row["distance_source"],
                approved=row["approved"],
                triple_table=str(row["match_key"]) in triple_keys,
                province_field=role == R.ROLE_FIELD
                and R.province_pays_field(row["match_code"], managed, row["match_at"]),
            )
        )
    # Reczne mecze z rachunkiem (np. SPARING) dopisane z karty klubu - osobna
    # tabela, bo przebieg serwera przepisuje obsady. Dokladamy je TUTAJ, bo to
    # jedyne zrodlo obsad dla zestawien, PDF-ow, „Moich rozliczen", siatki
    # miesiecy i panelu klubow. Import w funkcji - tamten modul importuje nas.
    from app.province_manual_charges import manual_assignments

    out.extend(await manual_assignments(province, judge_ids=judge_ids))
    return out


async def _base(province: str) -> dict:
    """
    Fakty okręgu, z których liczy się KAŻDY miesiąc i sezon: tabele stawek,
    nazwiska i wszystkie obsady (z ręcznymi meczami).

    Pamiętane w `settlement_cache` - przełączenie miesiąca albo sezonu nie
    czyta już całej historii z bazy, tylko przelicza silnik na gotowych danych.
    ⚠ Wynik jest WSPÓLNY: nie zmieniać list i słowników w miejscu (wyjątek:
    `names` dostaje nazwiska dociągnięte z obsad, patrz `load_settlement`).
    """
    province = require_province(province)

    async def compute() -> dict:
        central_versions, province_versions = await _versions(province)
        names = await _judge_names(province)
        everything = await _assignments(province)
        # Placacy i reczne decyzje o wyjezdzie zbiorczym (25.11.2026) - na
        # obsadach, zanim pojda do ktoregokolwiek rachunku.
        from app.province_settlement_trips import annotate_trips

        await annotate_trips(
            province,
            everything,
            central_versions=central_versions,
            province_versions=province_versions,
            now=_now(),
        )
        # Bomby z Rejestru nieobecnosci (06.10.2026): obsada z czynna bomba nie
        # jest wyplacana ani doliczana klubowi. Odsiew TUTAJ, bo z tej bazy licza
        # sie wszystkie zestawienia, PDF-y, „Moje rozliczenie", siatka miesiecy
        # i panel klubow - jedno miejsce zamiast pieciu.
        bombs = await _active_bombs()
        hits = SB.match_bombs(bombs, everything, names=names)
        payable, bombed = SB.split_bombed(everything, hits)
        # Bomby bez obsady w rozliczeniu (07.10.2026) - wchodza do okresu po
        # dacie wpisu, z kara (`settlement_bombs.unlinked`).
        # Nie wolno używać `names.keys()`: słownik zawiera globalny katalog
        # ZPRP, więc wpuszczał tu niepowiązane bomby ze Śląska do Dolnego Śląska.
        province_ids = await _province_judge_ids(province)
        province_ids.update(str(item.judge_id).strip() for item in everything)
        loose = SB.unlinked(bombs, hits, province_ids)
        return {
            "central_versions": central_versions,
            "province_versions": province_versions,
            "names": names,
            "assignments": payable,
            "bombed": bombed,
            "unlinked_bombs": loose,
        }

    return await SC.remember("base", province, (), compute)


async def load_settlement(
    province: str,
    *,
    year: int,
    month: int,
    include_future: bool = False,
    include_zprp: bool = False,
    judge_ids: Optional[list[str]] = None,
    extra: Optional[list[E.Assignment]] = None,
    period_id: Optional[str] = None,
    span: Optional[tuple[date, date]] = None,
    scope: Optional[dict] = None,
) -> dict:
    """
    Jedno wejscie dla panelu, aplikacji i PDF-ow.

    `span` - dowolny zakres dni zamiast miesiaca (bez `period_id`): luka
    miedzy okresami okregu w sezonie sedziego (`settlement_payout_ranges`).
    `scope` - gotowe rozpoznanie platnikow (`club_scope`) policzone raz na
    caly sezon sedziego, zamiast osobno w kazdym okresie.

    `extra` - obsady spoza bazy, doklejone tylko do TEGO rachunku (prognoza
    przyszlych meczow z telefonu, `_forecast_assignments`). Nigdy nie trafiaja
    do pamieci podrecznej ani do tabeli.

    `include_zprp` - czy doliczyc obsady rozliczane przez ZPRP (boiskowi
    i delegaci na meczach centralnych, stoliki MP). Domyslnie NIE, bo to jest
    rozliczenie OKREGU. Przelacznik ma tylko panel webowy; aplikacja sedziego
    nie przekazuje go nigdy.
    """
    province = require_province(province)
    date_from, date_to, configured_period = await settlement_range(
        province, year, month, period_id
    )
    split_period = period_id
    if span is not None and not period_id:
        # Luka krótsza niż miesiąc ma własny klucz podziału - podział
        # całego miesiąca nie pasuje do jego kawałka.
        if tuple(span) != (date_from, date_to):
            split_period = f"g:{span[0].isoformat()}"
        date_from, date_to = span
    base = await _base(province)
    central_versions = base["central_versions"]
    province_versions = base["province_versions"]
    names = base["names"]
    if judge_ids:
        wanted = {str(item) for item in judge_ids}
        assignments = [item for item in base["assignments"] if item.judge_id in wanted]
        bombed = [pair for pair in base.get("bombed", []) if pair[0].judge_id in wanted]
        loose_bombs = [b for b in base.get("unlinked_bombs", []) if b.judge_id in wanted]
    else:
        assignments = base["assignments"]
        bombed = list(base.get("bombed", []))
        loose_bombs = list(base.get("unlinked_bombs", []))
    if extra:
        assignments = [*assignments, *extra]
    now = _now()

    # Sedzia bez nazwiska nie czeka na dobowe odswiezenie: jego mecz w API ZPRP
    # mowi, jak sie nazywa (`settlement_names`). Tylko ci z tego miesiaca i z
    # limitem czasu - wolne API nie moze trzymac zestawienia.
    unnamed = {
        item.judge_id
        for item in assignments
        if is_missing_name(names.get(item.judge_id, ""), item.judge_id)
        and (item.match_at is None or date_from <= item.match_at.date() <= date_to)
    }
    if unnamed:
        try:
            await asyncio.wait_for(
                fill_missing_names(province, only=unnamed, limit=20),
                timeout=NAME_FILL_SECONDS,
            )
        except asyncio.TimeoutError:
            logger.info("[settlement] %s: nazwiska z obsad nie zdazyly w limicie", province)
        except Exception as exc:
            logger.warning("[settlement] %s: nazwiska z obsad meczow: %s", province, exc)
        fresh = await _judge_names(province)
        # Dociągnięte nazwiska trafiają też do wspólnych faktów okręgu - inny
        # miesiąc nie będzie o nie pytał API drugi raz.
        base["names"].update(fresh)
        names = {**names, **fresh}

    entries = await asyncio.to_thread(E.settle_judges, assignments, province=province, central_versions=central_versions, province_versions=province_versions, now=now, date_from=date_from, date_to=date_to, include_future=include_future, include_zprp=include_zprp, names=names)
    # Klub moze byc prowadzony w panelu, ale rozliczac obsade poza okregiem.
    # Najpierw rozpoznajemy takie mecze na pelnym wyliczeniu, potem liczymy obie
    # grupy ponownie. To wazne dla podatku miesiecznego i wspolnych dojazdow.
    probe = [match for entry in entries for match in entry.matches]
    if scope is None:
        if judge_ids:
            # Platnika TURNIEJU rozstrzyga caly dzien w hali, nie mecze jednego
            # sedziego (08.10.2026): sam sedzia z jednym meczem turnieju mial
            # inny wynik niz panel, ktory widzi wszystkie mecze w hali.
            mates = _tournament_mates(base["assignments"], assignments, date_from, date_to)
            if mates:
                probe = probe + [
                    match
                    for entry in await asyncio.to_thread(E.settle_judges, mates, province=province, central_versions=central_versions, province_versions=province_versions, now=now, date_from=date_from, date_to=date_to, include_future=True, include_zprp=include_zprp, names=names)
                    for match in entry.matches
                ]
        scope = await club_scope(province, season_of(date_from), probe)
    if judge_ids:
        scope = _scope_for(scope, {item.match_key for item in assignments})
    outside_keys = scope["match_keys"]
    # „Nie obciazaj klubow" = nikt u nas nie placi (06.10.2026): mecz wypada
    # z wyplat okregu, a sedzia widzi go w „Poza rozliczeniem okregu".
    excluded_keys = scope.get("excluded_keys") or set()
    excluded = [
        match
        for entry in entries
        for match in entry.matches
        if match.match_key in excluded_keys
    ]
    outside_entries = []
    if outside_keys or excluded_keys:
        common = dict(
            province=province,
            central_versions=central_versions,
            province_versions=province_versions,
            now=now,
            date_from=date_from,
            date_to=date_to,
            include_future=include_future,
            include_zprp=include_zprp,
            names=names,
        )
        entries = E.settle_judges(
            [
                item
                for item in assignments
                if item.match_key not in outside_keys and item.match_key not in excluded_keys
            ],
            **common,
        )
        if outside_keys:
            outside_entries = E.settle_judges(
                [item for item in assignments if item.match_key in outside_keys], **common
            )
    # Obsady ZPRP liczymy ZAWSZE, niezaleznie od przelacznika: wylaczone musza
    # sie wytlumaczyc („1 mecz poza rozliczeniem okregu"), zamiast znikac bez
    # slowa, a przelacznik pokazuje, ile ich dojdzie.
    zprp = E.zprp_matches(
        assignments,
        now=now,
        date_from=date_from,
        date_to=date_to,
        include_future=include_future,
    )
    # Podział puli na listy sędziowskie: sędzia z WYDANYMI listami ma koszty,
    # podatek i netto jako sumę list (każda lista to osobny rachunek). Import
    # w funkcji - tamten moduł importuje nas.
    from app.province_settlement_splits import apply_splits

    # Podział należy do miesiąca ALBO do okresu wypłat (`period_id` w kluczu
    # tabeli) - podział miesiąca nie przykleja się do okresu i odwrotnie,
    # bo w grudniu mogą istnieć dwa różne okresy z tym samym miesiącem wypłaty.
    await apply_splits(province, year, month, entries, split_period)

    # Podpowiedz „zdjac?" przy meczach rozgrywek innych okregow, z ktorych juz
    # zdejmowano mecze (06.10.2026). Mecz zostaje - decyduje czlowiek.
    from app.province_settlement_exclusions import apply_hints, exclusion_hints

    try:
        apply_hints(entries, await exclusion_hints(province))
    except Exception as exc:  # podpowiedz to wygoda - nie moze zatrzymac rozliczenia
        logger.warning("[settlement] %s: podpowiedzi zdjecia meczow: %s", province, exc)

    # Bomby z okresu i kary - po listach sedziowskich, bo kara schodzi z kwoty
    # do wyplaty, ktora listy juz ustalily (`settlement_bombs`).
    bomb_rows = _bomb_rows(
        bombed,
        province=province,
        central_versions=central_versions,
        province_versions=province_versions,
        now=now,
        date_from=date_from,
        date_to=date_to,
        include_future=include_future,
        names=names,
    )
    bomb_rows.extend(_loose_bomb_rows(loose_bombs, date_from=date_from, date_to=date_to, names=names))
    bomb_rows.sort(key=lambda row: (row["match_at"] or "", row["match_key"]))
    penalties = _apply_penalties(entries, bomb_rows, first=await _penalty_list(province))

    return {
        "province": province,
        "period": {
            "year": year,
            "month": month,
            "from": date_from.isoformat(),
            "to": date_to.isoformat(),
            "id": configured_period.get("id") if configured_period else None,
            "season": configured_period.get("season") if configured_period else None,
            "payout_date": configured_period.get("payout_date") if configured_period else None,
            "kind": configured_period.get("kind") if configured_period else "month",
            "label": configured_period.get("label") if configured_period else "",
        },
        "include_future": include_future,
        "include_zprp": include_zprp,
        "entries": entries,
        "totals": E.totals_of(entries),
        "travel": E.travel_rows(entries),
        "zprp": zprp,
        "excluded": excluded,
        "bombs": bomb_rows,
        "penalties": penalties,
        "outside_district": {
            "clubs": scope["clubs"],
            # Mecz -> klub, ktory go placi. Bez tego wycinek jednego sedziego
            # z miesiaca CALEGO okregu (`_judge_payload`) dostawal liste
            # wszystkich klubow okregu, a aplikacja pisala przy meczu nie ten
            # klub (14.11.2026: LCK/50 w Zorach „wyplaca MKS Siemion").
            "club_of": {
                match_key: club
                for match_key, club in (scope.get("club_of") or {}).items()
                if match_key in outside_keys
            },
            "entries": outside_entries,
            "totals": E.totals_of(outside_entries),
            "travel": E.travel_rows(outside_entries),
        },
    }


def _tournament_mates(
    everything: list, mine: list, date_from: date, date_to: date
) -> list:
    """
    Obsady INNYCH sedziow z tych samych turniejow (dzien w hali), co mecze
    `mine` - tylko po to, zeby `club_scope` rozstrzygal platnika turnieju na
    tym samym zbiorze meczow, co panel okregu.
    """
    from app.club_charges import tournament_key

    def key(item) -> str:
        return tournament_key(item.match_code, item.match_at, None, item.hall, item.city)

    lo, hi = date_from.toordinal() - 1, date_to.toordinal() + 1
    near = lambda item: item.match_at is not None and lo <= item.match_at.date().toordinal() <= hi
    keys = {key(item) for item in mine if near(item)} - {""}
    if not keys:
        return []
    own = {item.judge_id for item in mine}
    return [item for item in everything if item.judge_id not in own and near(item) and key(item) in keys]


def _scope_for(scope: dict, keys: set[str]) -> dict:
    """Rozpoznanie platnikow zawezone do meczow jednego sedziego (kluby z jego meczow)."""
    club_of = scope.get("club_of") or {}
    counts: dict[str, int] = {}
    for match_key in scope["match_keys"] & keys:
        club = club_of.get(match_key)
        if club:
            counts[club] = counts.get(club, 0) + 1
    return {
        **scope,
        "match_keys": scope["match_keys"] & keys,
        "excluded_keys": (scope.get("excluded_keys") or set()) & keys,
        "clubs": [{**club, "matches": counts[club["club_id"]]} for club in scope["clubs"] if club["club_id"] in counts],
    }


def _judge_clubs(outside: dict, rows: list[dict]) -> list[dict]:
    """
    Kluby, ktore placa mecze JEDNEGO sedziego, i platnik przy kazdym jego meczu.

    `/me` bierze wycinek z miesiaca calego okregu, gdy ten jest w pamieci - a tam
    `clubs` to wszystkie kluby okregu placace same. Aplikacja skleja ich nazwy
    w jeden napis, wiec sedzia z jednym meczem MTS Trendy Top Zory czytal
    „wyplaca MKS Siemion SP4 Siemianowice Slaski…" (zgloszone 14.11.2026).
    Zawezamy liste do klubow z `rows` i dopisujemy kazdemu wierszowi
    `club_id`/`club_name` (wiersze zmieniamy w miejscu - to swieze slowniki
    z `_entry_json`). Starsza aplikacja czyta tylko `clubs`, nowa - pole wiersza.
    """
    clubs = outside.get("clubs") or []
    if not rows:
        return []
    club_of = outside.get("club_of")
    if club_of is None:
        # Wynik policzony przed ta zmiana - lepiej pelna lista niz pusta.
        return clubs
    by_id = {club["club_id"]: club for club in clubs}
    counts: dict[str, int] = {}
    seen: set[str] = set()
    for row in rows:
        club_id = club_of.get(row.get("match_key"))
        if not club_id:
            continue
        row["club_id"] = club_id
        row["club_name"] = (by_id.get(club_id) or {}).get("club_name") or ""
        if row["match_key"] not in seen:
            seen.add(row["match_key"])
            counts[club_id] = counts.get(club_id, 0) + 1
    return [{**club, "matches": counts[club["club_id"]]} for club in clubs if club["club_id"] in counts]


def _bomb_rows(
    bombed: list,
    *,
    province: str,
    central_versions: list,
    province_versions: list,
    now: datetime,
    date_from: date,
    date_to: date,
    include_future: bool,
    names: Optional[dict[str, str]] = None,
) -> list[dict]:
    """
    Obsady zdjete bomba w okresie - do oznaczenia meczu i do kary.

    „Przepadlo" to kwota, ktora okreg zaplacilby za ten jeden mecz (ryczalt
    i dojazd liczone jak samotny mecz - bez turnieju i bez podatku miesiaca).
    Obsady rozliczane przez ZPRP nie byly pieniedzmi okregu - przepada 0 zl.
    """
    out: list[dict] = []
    for assignment, bomb in bombed:
        when = assignment.match_at.date() if assignment.match_at else None
        if when is None or when < date_from or when > date_to:
            continue
        settled = E.settle_match(
            assignment,
            province=province,
            central_versions=central_versions,
            province_versions=province_versions,
            now=now,
        )
        if settled.future and not include_future:
            continue
        zprp_reason = settled.zprp_reason
        out.append(
            {
                "match_key": assignment.match_key,
                "judge_id": assignment.judge_id,
                "name": E.display_judge_name((names or {}).get(assignment.judge_id, "")),
                "match_at": assignment.match_at.isoformat() if assignment.match_at else None,
                "day": when.isoformat(),
                "code": assignment.match_code,
                "category": settled.category,
                "role": assignment.role,
                "city": assignment.city or assignment.hall,
                "teams": assignment.teams,
                "future": settled.future,
                "reason": SB.REASON_BOMB,
                "reason_label": SB.REASON_LABEL,
                "kind": "bomb",
                "bomb_id": bomb.bomb_id,
                "bomb_source": bomb.source,
                "bomb_note": bomb.note or None,
                "bomb_created_at": bomb.created_at.isoformat() if bomb.created_at else None,
                "penalty": bomb.penalty,
                "penalty_auto": bomb.penalty_auto,
                "penalty_ordinal": bomb.penalty_ordinal,
                "lost_gross": 0.0 if zprp_reason else settled.gross,
                "lost_travel": 0.0 if zprp_reason else settled.travel,
            }
        )
    out.sort(key=lambda row: (row["match_at"] or "", row["match_key"]))
    return out


def _loose_bomb_rows(
    bombs: list,
    *,
    date_from: date,
    date_to: date,
    names: Optional[dict[str, str]] = None,
) -> list[dict]:
    """
    Bomby bez obsady w rozliczeniu, których dzień (czas polski) wypada
    w okresie - wiersz w „Poza wypłatą" z karą, bez kwoty, która przepadła.
    """
    out: list[dict] = []
    for bomb in bombs:
        day = SB.pl_day(bomb.match_at)
        if day is None or day < date_from or day > date_to:
            continue
        out.append(
            {
                "match_key": f"bomb:{bomb.bomb_id}",
                "judge_id": bomb.judge_id,
                "name": E.display_judge_name((names or {}).get(bomb.judge_id, "") or bomb.subject_name),
                "match_at": bomb.match_at.isoformat() if bomb.match_at else None,
                "day": day.isoformat(),
                "code": bomb.match_code or "",
                "category": "",
                "role": "",
                "city": "",
                "teams": bomb.label,
                "future": False,
                "reason": SB.REASON_BOMB,
                "reason_label": SB.REASON_UNLINKED_LABEL,
                "kind": "bomb",
                "unlinked": True,
                "bomb_id": bomb.bomb_id,
                "bomb_source": bomb.source,
                "bomb_note": bomb.note or None,
                "bomb_created_at": bomb.created_at.isoformat() if bomb.created_at else None,
                "penalty": bomb.penalty,
                "penalty_auto": bomb.penalty_auto,
                "penalty_ordinal": bomb.penalty_ordinal,
                "lost_gross": 0.0,
                "lost_travel": 0.0,
            }
        )
    return out


def _apply_penalties(entries: list, bomb_rows: list[dict], first: str = "A") -> dict[str, dict]:
    """
    Kary za bomby na wpisach sedziow - regula w lisciu `settlement_bombs`.

    12.10.2026: kara pomniejsza BRUTTO (netto spada dokladnie o kare), a przy
    listach schodzi najpierw z listy kar z „Wygladu dokumentow" (`first`).
    """
    return SB.apply_penalties(entries, bomb_rows, first=first)


async def _penalty_list(province: str) -> str:
    """Lista, z ktorej najpierw schodzi kara - ustawienie okregu (domyslnie A)."""
    try:
        from app.province_settlement_register import doc_settings

        return str((await doc_settings(province)).get("penalty_list") or "A")
    except Exception:  # ustawienie to wygoda - nie zatrzymuje rozliczenia
        return "A"


async def cached_settlement(
    province: str,
    *,
    year: int,
    month: int,
    include_future: bool = False,
    include_zprp: bool = False,
    period_id: Optional[str] = None,
) -> dict:
    """
    `load_settlement` całego okręgu z pamięci (`settlement_cache`).

    Wynik jest WSPÓLNY dla wszystkich pytających - tylko do odczytu.
    """
    key = require_province(province)
    if not period_id:
        month_range(year, month)
    return await SC.remember(
        "month",
        key,
        (int(year), int(month), str(period_id or ""), bool(include_future), bool(include_zprp)),
        lambda: load_settlement(
            key,
            year=year,
            month=month,
            include_future=include_future,
            include_zprp=include_zprp,
            period_id=period_id,
        ),
    )


# ---------------------------------------------------------------------------
# Serializacja
# ---------------------------------------------------------------------------

def _match_json(match: E.SettledMatch) -> dict:
    return {
        "match_key": match.match_key,
        "match_at": match.match_at.isoformat() if match.match_at else None,
        "day": match.day.isoformat() if match.day else None,
        "code": match.match_code,
        "category": match.category,
        "level": match.level,
        # ⚠ „x3" doklejamy do ROLI, bo to jedyne pole, ktore aplikacja sedziego
        # juz pokazuje przy meczu - dzieki temu potrojny ryczałt widac bez
        # wydawania nowego builda. W bazie rola zostaje czysta.
        "role": match.role + (" x3" if match.triple_table else ""),
        "origin": match.origin,
        "city": match.city,
        "teams": match.teams,
        "distance_km": match.distance_km,
        "distance_source": match.distance_source,
        "home_city": match.home_city,
        # Dokument, który zamroził miasto zamieszkania i dojazd (06.11.2026).
        "home_locked": match.home_locked,
        "km_rate": match.km_rate,
        "gross": match.gross,
        "travel": match.travel,
        "travel_shared": match.travel_shared,
        "future": match.future,
        "approved": match.approved,
        "stage": match.stage,
        "stage_guessed": match.stage_guessed,
        "status": match.status,
        "zprp_reason": match.zprp_reason,
        "triple_table": match.triple_table,
        # Turniej dzieci - po tych polach listy sklejaja mecze w jedna karte.
        "tournament_key": match.tournament_key,
        "tournament_size": match.tournament_size,
        "rate_shared": match.rate_shared,
        # „Z rozgrywek E/JmK zdjeto juz 3 mecze - zdjac tez ten?" albo None.
        "exclude_hint": match.exclude_hint,
        # Wyjazd zbiorczy zwyklych meczow (25.11.2026) - stan do pokazania w panelu.
        "trip_candidate": match.trip_candidate,
        "trip_group": match.trip_group,
        "trip_mode": match.trip_mode,
        "trip_result": match.trip_result,
        "trip_reason": match.trip_reason,
        "trip_payer": match.payer,
        # Pozycja ręczna (`origin: "manual"`): {kind: "match"|"tournament", record_id,
        # a dla turnieju name, day_from, day_to, hall, days, pay_mode, matches, rate,
        # fee_entered}. Turniej to jeden wiersz osoby; `hall` też w polu `hall`.
        "manual": match.manual_info,
        "hall": match.hall,
        "tax_mode": match.tax_mode,
        "travel_days": match.travel_days,
    }


def _excluded_json(match: E.SettledMatch) -> dict:
    """Mecz zdjety z rozliczen przyciskiem „Nie obciazaj klubow" - BEZ kwot."""
    return {
        "match_key": match.match_key,
        "judge_id": match.judge_id,
        "match_at": match.match_at.isoformat() if match.match_at else None,
        "day": match.day.isoformat() if match.day else None,
        "code": match.match_code,
        "category": match.category,
        "role": match.role,
        "city": match.city or match.hall,
        "teams": match.teams,
        "future": match.future,
        "reason": R.NOT_PAID_EXCLUDED,
        "reason_label": R.ZPRP_REASONS.get(R.NOT_PAID_EXCLUDED, ""),
        "kind": "excluded",
    }


def _zprp_json(match: E.ZprpMatch) -> dict:
    """Obsada rozliczana przez ZPRP - BEZ kwot, bo okreg ich nie wyplaca."""
    return {
        "match_key": match.match_key,
        "judge_id": match.judge_id,
        "match_at": match.match_at.isoformat() if match.match_at else None,
        "day": match.day.isoformat() if match.day else None,
        "code": match.match_code,
        "category": match.category,
        "role": match.role,
        "city": match.city,
        "teams": match.teams,
        "future": match.future,
        "reason": match.reason,
        "reason_label": R.ZPRP_REASONS.get(match.reason, ""),
        "kind": "zprp",
    }


def _zprp_summary(matches: list[E.ZprpMatch], *, included: bool) -> dict:
    reasons: dict[str, int] = {}
    for item in matches:
        reasons[item.reason] = reasons.get(item.reason, 0) + 1
    return {
        "included": included,
        "count": len(matches),
        "judges": len({m.judge_id for m in matches}),
        "reasons": reasons,
    }


def _entry_json(entry: E.JudgeSettlement, *, with_matches: bool) -> dict:
    payload = {
        "judge_id": entry.judge_id,
        "name": E.display_judge_name(entry.judge_name),
        "matches": entry.match_count,
        "future": entry.future_count,
        "gross": entry.gross,
        "costs": entry.costs,
        "taxable": entry.taxable,
        "tax": entry.tax,
        "net": entry.net,
        "travel": entry.travel,
        "total": entry.total,
        # Kara za bombe potracona w tym okresie i to, czego nie dalo sie potracic.
        "penalty": entry.penalty,
        "penalty_left": entry.penalty_left,
        # 12.10.2026: kara pomniejsza brutto - brutto przed kara i ile zabrala.
        "gross_due": entry.gross_due if entry.gross_due is not None else entry.gross,
        "penalty_gross": entry.penalty_gross,
        "missing_distance": entry.missing_distance,
        "missing_rate": entry.missing_rate,
        "guessed_stage": entry.guessed_stage,
        # Podział puli na części („2 części", nieaktywny) albo None.
        "split": entry.split,
        # Mecze z podpowiedzią „zdjąć?" - czekają na decyzję człowieka.
        "to_decide": sum(1 for m in entry.matches if m.exclude_hint),
        # Osoba z kartoteki ręcznej (bez numeru ZPRP, klucz `mp:<id>`) i jej tryb
        # podatku: judge | gross | net (`manual_people_rules`).
        "manual_person": entry.manual_person,
        "tax_mode": entry.tax_mode,
    }
    if with_matches:
        payload["rows"] = [_match_json(m) for m in entry.matches]
    return payload


def _travel_json(row: E.TravelRow) -> dict:
    return {
        "judge_id": row.judge_id,
        "name": E.display_judge_name(row.judge_name),
        "day": row.day.isoformat() if row.day else None,
        "route": row.route,
        "one_way_km": row.one_way_km,
        "total_km": row.total_km,
        "rate": row.rate,
        "amount": row.amount,
        "distance_source": row.distance_source,
        "manual_person": MP.is_person_id(row.judge_id),
        "days": row.days,
    }


# ---------------------------------------------------------------------------
# Moduly (panel admina)
# ---------------------------------------------------------------------------

class ModuleToggleRequest(BaseModel):
    enabled: bool


@router.get("/modules", summary="Które okręgi mają włączone Statystyki i Rozliczenia")
async def list_modules():
    rows = await database.fetch_all(select(province_modules))
    # Klucz odpowiedzi to NAZWA dla czlowieka ("ŚLĄSKIE"), bo tak identyfikuje
    # wojewodztwa aplikacja. Wiersze sprzed ujednolicenia zapisu i po nim zlewaja
    # sie tu w jeden wpis.
    out: dict[str, dict[str, bool]] = {}
    for row in rows:
        entry = out.setdefault(display(row["province"]), {})
        module = str(row["module"])
        entry[module] = entry.get(module, False) or bool(row["enabled"])
    return {"modules": MODULES, "provinces": out}


@router.put("/modules/{province}/{module}", summary="Włącz lub wyłącz moduł w okręgu")
async def set_module(
    province: str,
    module: str,
    payload: ModuleToggleRequest,
    _admin: dict = Depends(require_app_admin),
):
    if module not in MODULES:
        raise HTTPException(400, f"Nieznany moduł: {module}")
    key = require_province(province)

    from sqlalchemy.dialects.postgresql import insert as pg_insert

    # Wiersze pod inna pisownia (sprzed ujednolicenia) znikaja przy pierwszym
    # przelaczeniu - inaczej dwa wiersze tego samego okregu moglyby mowic dwie
    # rozne rzeczy.
    legacy = [name for name in spellings(key) if name != key]
    if legacy:
        await database.execute(
            province_modules.delete().where(
                and_(
                    province_modules.c.province.in_(legacy),
                    province_modules.c.module == module,
                )
            )
        )

    statement = pg_insert(province_modules).values(
        province=key, module=module, enabled=payload.enabled
    )
    await database.execute(
        statement.on_conflict_do_update(
            index_elements=[province_modules.c.province, province_modules.c.module],
            set_={"enabled": payload.enabled},
        )
    )
    return {"province": display(key), "module": module, "enabled": payload.enabled}


# ---------------------------------------------------------------------------
# Odczyt
# ---------------------------------------------------------------------------

@router.get("/status", summary="Kiedy dane okręgu schodziły ostatni raz")
async def status(province: str = Query(...)):
    key = require_province(province)
    run = await last_run(key)
    now = _now()

    def iso(value):
        return value.isoformat() if value else None

    return {
        "province": key,
        "display": display(key),
        "stats_enabled": await module_enabled(key, "stats"),
        "settlements_enabled": await module_enabled(key, "settlements"),
        "tables_enabled": await module_enabled(key, "tables"),
        "last_run": {
            "id": run.get("id"),
            "kind": run.get("kind"),
            "started_at": iso(run.get("started_at")),
            "finished_at": iso(run.get("finished_at")),
            # Klient sledzi przebieg w tle po `id` i tym znaczniku.
            "running": run_is_active(
                run.get("started_at"),
                run.get("finished_at"),
                now,
                run.get("heartbeat_at"),
            ),
            "ok": run.get("ok"),
            "judges": run.get("judges"),
            "matches": run.get("matches"),
            "outside_matches": run.get("outside_matches"),
            "error": run.get("error"),
            # Jakie sezony objal przebieg - pierwszy i reczny potrafia ich
            # miec kilkanascie, zwykly tylko biezacy.
            "seasons": [s for s in str(run.get("seasons") or "").split(",") if s],
            # Prawdziwy postep: klucz etapu (login, judges, matches, venues, km,
            # save, done) i licznik w jego obrebie (null = etap bez licznika).
            "stage": run.get("stage"),
            "stage_done": run.get("stage_done"),
            "stage_total": run.get("stage_total"),
        } if run else None,
    }


@router.get("/summary", summary="Rozliczenie okręgu za miesiąc")
async def summary(
    request: Request,
    province: str = Query(...),
    year: int = Query(...),
    month: int = Query(...),
    include_future: bool = Query(False),
    include_zprp: bool = Query(False, description="Dolicz obsady rozliczane przez ZPRP"),
    period_id: Optional[str] = Query(None),
    _access: None = Depends(panel_read_gate(PANEL_SETTLEMENTS, "Odczyt rozliczen okregu")),
):
    key = require_province(province)
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    await settlement_range(key, year, month, period_id)
    # Numer dokumentu zmienia się po każdym wydruku, a rachunek nie - więc jest
    # częścią klucza pamięci, a nie powodem, żeby liczyć miesiąc od nowa.
    from app.province_settlement_register import season_of_period, suggestion

    hint = (await suggestion(key, "zestawienie", await season_of_period(key, year, month, period_id)))["number"]

    async def build() -> dict:
        data = await cached_settlement(
            key, year=year, month=month, include_future=include_future, include_zprp=include_zprp,
            period_id=period_id,
        )
        return {
            "province": data["province"],
            "period": data["period"],
            "include_future": include_future,
            "include_zprp": include_zprp,
            "totals": data["totals"],
            "entries": [_entry_json(e, with_matches=False) for e in data["entries"]],
            "outside_district": {
                "clubs": data["outside_district"]["clubs"],
                "totals": data["outside_district"]["totals"],
                "entries": [
                    _entry_json(e, with_matches=False)
                    for e in data["outside_district"]["entries"]
                ],
            },
            "zprp": _zprp_summary(data["zprp"], included=include_zprp),
            # Poza wyplata z innych powodow niz ZPRP (06.10.2026).
            "not_paid": {
                "excluded": len(data.get("excluded") or []),
                "bombs": len(data.get("bombs") or []),
                "penalty": round(sum(p["applied"] for p in (data.get("penalties") or {}).values()), 2),
                "penalty_left": round(sum(p["left"] for p in (data.get("penalties") or {}).values()), 2),
            },
            "document_number_hint": hint,
            # Mecze z podpowiedzią „zdjąć?" w całym okresie (06.10.2026).
            "to_decide": sum(1 for e in data["entries"] for m in e.matches if m.exclude_hint),
            # Kontrola nazwisk (07.10.2026): numer, pod ktorym panel okregu ma
            # kogos innego niz ZPRP, i to samo nazwisko pod kilkoma numerami.
            "name_check": await _name_check(key, data),
        }

    pack = await SC.packed(
        "summary", key, (int(year), int(month), str(period_id or ""), bool(include_future), bool(include_zprp), hint), build
    )
    return SC.respond(request, pack)


async def _name_check(key: str, data: dict) -> dict:
    """Konflikty nazwisk wsród sędziów okresu - patrz `settlement_names_rules`."""
    from app.settlement_names import judge_names_checked
    from app.settlement_names_rules import duplicate_names

    try:
        names, conflicts = await judge_names_checked(key)
    except Exception as exc:  # kontrola to pomoc - nie moze zatrzymac ekranu
        logger.warning("[settlement] %s: kontrola nazwisk: %s", key, exc)
        return {"conflicts": [], "duplicates": []}
    ids = {e.judge_id for e in data["entries"]} | {
        e.judge_id for e in data["outside_district"]["entries"]
    }
    return {
        "conflicts": [item for item in conflicts if item["judge_id"] in ids],
        "duplicates": duplicate_names(names, ids),
    }


async def _solo_table_matches(province: str, keys: list[str]) -> set[str]:
    """
    Mecze, na ktorych przy stoliku stal JEDEN sedzia.

    Tylko tam wolno zaproponowac potrojny ryczałt - a liczbe stolikowych zna
    caly okreg, nie pojedynczy sedzia, wiec pytamy o nia osobno.
    """
    if not keys:
        return set()
    rows = await database.fetch_all(
        select(
            province_settlement_matches.c.match_key,
            func.count().label("crew"),
        )
        .where(
            and_(
                province_settlement_matches.c.province == province,
                province_settlement_matches.c.match_key.in_(keys),
                province_settlement_matches.c.role == R.ROLE_TABLE,
                province_settlement_matches.c.active.is_(True),
            )
        )
        .group_by(province_settlement_matches.c.match_key)
    )
    return {str(row["match_key"]) for row in rows if int(row["crew"] or 0) == 1}


async def _judge_payload(
    key: str,
    judge_id: str,
    *,
    year: int,
    month: int,
    include_future: bool,
    include_zprp: bool,
    data: Optional[dict] = None,
    solo: Optional[set[str]] = None,
    period_id: Optional[str] = None,
) -> dict:
    """
    Wspolna tresc `/judge/{id}`, `/judges` i `/me`.

    Osobna funkcja, a nie wolanie jednej trasy z drugiej: trasa wolana wprost
    dostaje za niepodany parametr obiekt `Query(False)`, ktory jest PRAWDZIWY -
    aplikacja sedziego dostalaby wtedy po cichu obsady ZPRP.

    `data` - gotowy miesiac calego okregu (z pamieci). Sedziowie licza sie
    niezaleznie od siebie (podatek, turnieje i dojazdy ida po sedzim), wiec
    wycinek z calego okregu to ten sam rachunek co liczenie jednej osoby.
    """
    if data is None:
        data = await load_settlement(
            key,
            year=year,
            month=month,
            include_future=include_future,
            include_zprp=include_zprp,
            judge_ids=[judge_id],
            period_id=period_id,
        )
    entry = next((e for e in data["entries"] if e.judge_id == judge_id), None)
    if entry is None:
        names = (await _base(key))["names"]
        entry = E.JudgeSettlement(judge_id=judge_id, judge_name=names.get(judge_id, ""))
    payload = _entry_json(entry, with_matches=True)
    outside_entry = next(
        (e for e in data["outside_district"]["entries"] if e.judge_id == judge_id),
        E.JudgeSettlement(judge_id=judge_id, judge_name=entry.judge_name),
    )
    outside_payload = _entry_json(outside_entry, with_matches=True)
    outside_clubs = _judge_clubs(data["outside_district"], outside_payload.get("rows") or [])
    if solo is None:
        solo = await _solo_table_matches(key, [item.match_key for item in entry.matches])
    for row in payload.get("rows") or []:
        row["triple_allowed"] = bool(
            row["match_key"] in solo
            and str(row["role"]).startswith(R.ROLE_TABLE)
            and R.triple_table_allowed(row["code"], R.ROLE_TABLE, key)
        )

    route_map = await _route_map(key, payload.get("rows") or [])
    return {
        "province": key,
        "period": data["period"],
        "include_future": include_future,
        "include_zprp": include_zprp,
        "route_map": route_map,
        "entry": payload,
        "travel": [_travel_json(r) for r in E.travel_rows([entry])],
        "outside_district": {
            "clubs": outside_clubs,
            "entry": outside_payload,
            "travel": [_travel_json(r) for r in E.travel_rows([outside_entry])],
        },
        # Obsady ZPRP tego sedziego. Doliczone przelacznikiem siedza tez
        # w `entry.rows` ze znacznikiem `zprp_reason`; niedoliczone - tylko tu,
        # zeby ekran mogl powiedziec, czemu mecz nie ma kwoty.
        #
        # 06.10.2026: ta sama lista niesie mecze, ktorych okreg nie wyplaca
        # z innego powodu - zdjete „Nie obciazaj klubow" (`kind: "excluded"`)
        # i zdjete bomba (`kind: "bomb"`, z kara). Starsze aplikacje pokazuja
        # je wtedy w bloku „Poza rozliczeniem okregu" z wlasnym opisem, zamiast
        # zgubic mecz bez slowa.
        "zprp": [
            *[_zprp_json(m) for m in data["zprp"] if m.judge_id == judge_id],
            *[_excluded_json(m) for m in data.get("excluded") or [] if m.judge_id == judge_id],
            *[row for row in data.get("bombs") or [] if row["judge_id"] == judge_id],
        ],
        "bombs": [row for row in data.get("bombs") or [] if row["judge_id"] == judge_id],
        "penalty": (data.get("penalties") or {}).get(judge_id),
    }


@router.get("/judges", summary="Szczegóły WSZYSTKICH sędziów miesiąca naraz")
async def judges_detail(
    request: Request,
    province: str = Query(...),
    year: int = Query(...),
    month: int = Query(...),
    include_future: bool = Query(False),
    include_zprp: bool = Query(False, description="Dolicz obsady rozliczane przez ZPRP"),
    period_id: Optional[str] = Query(None),
    _access: None = Depends(panel_read_gate(PANEL_SETTLEMENTS, "Odczyt rozliczen okregu")),
):
    """
    Każdy sędzia miesiąca w kształcie `/judge/{id}` - panel ściąga to raz, w tle,
    i potem otwiera podgląd dowolnego sędziego od ręki, bez pytania serwera.
    """
    key = require_province(province)
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    await settlement_range(key, year, month, period_id)

    async def build() -> dict:
        data = await cached_settlement(
            key, year=year, month=month, include_future=include_future, include_zprp=include_zprp,
            period_id=period_id,
        )
        ids: list[str] = []
        for entry in [*data["entries"], *data["outside_district"]["entries"]]:
            if entry.judge_id not in ids:
                ids.append(entry.judge_id)
        # Jedno zapytanie o stoliki dla całego miesiąca zamiast jednego na sędziego.
        solo = await _solo_table_matches(
            key, sorted({m.match_key for entry in data["entries"] for m in entry.matches})
        )
        judges = {}
        for judge_id in ids:
            judges[judge_id] = await _judge_payload(
                key,
                judge_id,
                year=year,
                month=month,
                include_future=include_future,
                include_zprp=include_zprp,
                data=data,
                solo=solo,
                period_id=period_id,
            )
        return {
            "province": key,
            "period": data["period"],
            "include_future": include_future,
            "include_zprp": include_zprp,
            "judges": judges,
        }

    pack = await SC.packed(
        "judges", key, (int(year), int(month), str(period_id or ""), bool(include_future), bool(include_zprp)), build
    )
    return SC.respond(request, pack)


@router.get("/judge/{judge_id}", summary="Rozliczenie jednego sędziego, z meczami")
async def judge_detail(
    judge_id: str,
    province: str = Query(...),
    year: int = Query(...),
    month: int = Query(...),
    include_future: bool = Query(False),
    include_zprp: bool = Query(False, description="Dolicz obsady rozliczane przez ZPRP"),
    period_id: Optional[str] = Query(None),
    _access: None = Depends(panel_read_gate(PANEL_SETTLEMENTS, "Odczyt rozliczen okregu")),
):
    key = require_province(province)
    data = await cached_settlement(
        key, year=year, month=month, include_future=include_future, include_zprp=include_zprp,
        period_id=period_id,
    )
    return await _judge_payload(
        key,
        judge_id,
        year=year,
        month=month,
        include_future=include_future,
        include_zprp=include_zprp,
        data=data,
        period_id=period_id,
    )


@router.get("/travel", summary="Lista kosztów przejazdów za miesiąc")
async def travel(
    province: str = Query(...),
    year: int = Query(...),
    month: int = Query(...),
    include_future: bool = Query(False),
    include_zprp: bool = Query(False, description="Dolicz obsady rozliczane przez ZPRP"),
    judge_ids: Optional[str] = Query(None, description="Numery sędziów po przecinku"),
    period_id: Optional[str] = Query(None),
    _access: None = Depends(panel_read_gate(PANEL_SETTLEMENTS, "Odczyt przejazdow okregu")),
):
    key = require_province(province)
    ids = [x.strip() for x in (judge_ids or "").split(",") if x.strip()] or None
    data = await cached_settlement(
        key, year=year, month=month, include_future=include_future, include_zprp=include_zprp,
        period_id=period_id,
    )
    # Wycinek z całego okręgu - dojazdy liczą się po sędzim, więc to ta sama lista.
    entries = [e for e in data["entries"] if ids is None or e.judge_id in ids]
    rows = [_travel_json(r) for r in E.travel_rows(entries)]
    return {
        "province": key,
        "period": data["period"],
        "rows": rows,
        "total": money_sum(r["amount"] for r in rows),
        "total_km": sum(r["total_km"] for r in rows),
    }


@router.get("/me", summary="Moje rozliczenie okręgowe - dla aplikacji sędziego")
async def mine(
    province: str = Query(...),
    judge_id: str = Query(...),
    year: int = Query(...),
    month: int = Query(...),
    include_future: bool = Query(False),
    period_id: Optional[str] = Query(None, description="Okres wypłat okręgu (jak w panelu)"),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
):
    key = require_province(province)
    await _stats_viewer_may(key, str(judge_id).strip(), payload)
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    # „Moje rozliczenie OKREGOWE": obsady ZPRP nigdy nie wchodza tu do kwot -
    # decyzja uzytkownika z 10.09.2026. Ekran dostaje je osobno, bez pieniedzy.
    # Miesiac calego okregu w pamieci (panel go liczyl) - bierzemy wycinek;
    # inaczej liczymy tylko tego sedziego, zeby telefon nie czekal na caly okreg.
    month_range(year, month)
    warm = SC.peek("month", key, (int(year), int(month), str(period_id or ""), bool(include_future), False))
    return await _judge_payload(
        key,
        judge_id,
        year=year,
        month=month,
        include_future=include_future,
        include_zprp=False,
        data=warm,
        period_id=period_id or None,
    )


async def _club_paid_keys(
    province: str,
    assignments: list,
    central_versions: list,
    province_versions: list,
    now: datetime,
    everything: Optional[list] = None,
) -> tuple[set[str], set[str]]:
    """
    Mecze, ktore placi KLUB, a nie okreg - dla calej historii naraz - oraz
    mecze zdjete z rozliczen „Nie obciazaj klubow" (nikt u nas nie placi).

    ⚠ `club_scope` potrzebuje meczow PRZELICZONYCH (`SettledMatch`): rozpoznaje
    gospodarza po nazwie i wyjatkach z panelu, a surowa obsada nie ma ani dnia,
    ani kategorii. Robimy wiec jeden przebieg silnika na calym zakresie -
    WYLACZNIE po to, zeby rozpoznac mecze. Kwoty licza sie pozniej miesiac po
    miesiacu, bo podatek i prog 200 zl ida od sumy MIESIACA.

    Przebieg rozpoznawczy swiadomie bierze wszystko (`include_future`,
    `include_zprp`): mecz placony przez klub ma wypasc z kwoty okregu niezaleznie
    od tego, jak ustawione sa przelaczniki.

    Okręg jako płatnik (24.09.2026): mecz przeniesiony w panelu klubów na
    okręg (wyjątek `team_id = OKREG`) NIGDY nie trafia do tych kluczy -
    `club_charges.build_charges` daje mu status `charged`, a nie `club-off`.
    Tak ma być: okręg go płaci, więc zostaje w rozliczeniu okręgu. Działa to
    w obie strony - mecz klubu, który sam płaci sędziom, po przeniesieniu na
    okręg wraca do rozliczenia okręgu, a po „Przywróć do klubu" znów z niego
    wypada.
    """
    days = [item.match_at.date() for item in assignments if item.match_at]
    if not days:
        return set(), set()
    # Jeden sędzia: płatnika turnieju rozstrzyga cały dzień w hali, jak w panelu.
    mates = _tournament_mates(everything, assignments, min(days), max(days)) if everything else []
    probe = await asyncio.to_thread(E.settle_judges, [*assignments, *mates], province=province, central_versions=central_versions, province_versions=province_versions, now=now, date_from=min(days), date_to=max(days), include_future=True, include_zprp=True)
    by_season: dict[str, list] = {}
    for entry in probe:
        for match in entry.matches:
            if match.day is None:
                continue
            by_season.setdefault(season_of(match.day), []).append(match)
    scope = await club_scope_many(province, by_season)
    own = {item.match_key for item in assignments}
    return scope["match_keys"] & own, (scope.get("excluded_keys") or set()) & own


def _merge_months(district: list[dict], club: list[dict]) -> list[dict]:
    """
    Sklada miesiace z dwoch rachunkow w jeden wiersz na miesiac.

    Kwoty sumujemy, bo to dwie ODDZIELNE wyplaty tego samego sedziego: okreg
    placi swoje, klub swoje, a kazda strona liczy koszty i podatek od SWOJEJ
    sumy miesiaca (patrz `load_settlement`) - i tak jest podatkowo, bo to dwaj
    rozni platnicy.

    `judges` to licznik osob, nie kwota, wiec bierzemy wieksza z dwoch wartosci
    zamiast sumowac. Doliczanie klubow wlacza wylacznie aplikacja sedziego, czyli
    zawsze jedna osoba - wtedy `max` jest dokladne.
    """
    out: dict[tuple[int, int], dict] = {}
    for row in [*district, *club]:
        stamp = (row["year"], row["month"])
        item = out.get(stamp)
        if item is None:
            out[stamp] = dict(row)
            continue
        for field, value in row.items():
            if field in ("year", "month"):
                continue
            if field == "judges":
                item[field] = max(item[field], value)
            else:
                item[field] = round(item[field] + value, 2)
    return [out[stamp] for stamp in sorted(out)]


async def _split_months(
    key: str,
    rows: list[dict],
    assignments: list,
    club_paid: set[str],
    common: dict,
    names: dict,
    judge_id: Optional[str],
) -> None:
    """
    Poprawka siatki o wydane listy sędziowskie - kafel miesiąca ma pokazać to
    samo, co ekran po kliknięciu (koszty i podatek liczone na każdej liście).
    Import w funkcji - tamten moduł importuje nas.
    """
    from app.province_settlement_splits import split_month_deltas

    deltas = await split_month_deltas(
        key,
        assignments=[item for item in assignments if item.match_key not in club_paid],
        common={**common, "names": names},
        judge_id=judge_id,
    )
    for row in rows:
        delta = deltas.get((row["year"], row["month"]))
        if not delta:
            continue
        row["tax"] = row["tax"] + delta["tax"]
        # Koszty i podstawa z groszami - obsady ZPRP (`central_tax_parts`).
        for field in ("costs", "taxable", "net", "total"):
            row[field] = round(row[field] + delta[field], 2)


async def _months_rows(
    key: str,
    *,
    judge_id: Optional[str],
    include_future: bool,
    include_zprp: bool,
    include_clubs: bool,
    extra: Optional[list[E.Assignment]] = None,
) -> list[dict]:
    """Treść `/months` - wspólna z prognozą (`extra` = mecze z telefonu)."""
    base = await _base(key)
    central_versions, province_versions = base["central_versions"], base["province_versions"]
    assignments = [
        item for item in base["assignments"] if not judge_id or item.judge_id == str(judge_id)
    ]
    if extra:
        assignments = [*assignments, *extra]
    now = _now()

    # PODZIAL WEDLUG TEGO, KTO PLACI - ta sama granica, co na ekranie miesiaca
    # (`load_settlement`). Kazda grupa liczy sie osobno, bo koszty uzyskania
    # i prog 200 zl ida od sumy miesiaca U DANEGO PLATNIKA.
    club_paid, excluded = await _club_paid_keys(
        key,
        assignments,
        central_versions,
        province_versions,
        now,
        everything=base["assignments"] if judge_id else None,
    )
    not_district = club_paid | excluded
    common = dict(
        province=key,
        central_versions=central_versions,
        province_versions=province_versions,
        now=now,
        include_future=include_future,
        include_zprp=include_zprp,
    )

    district = [item for item in assignments if item.match_key not in not_district]
    rows = E.monthly_totals(district, **common)
    # Wydane listy sędziowskie: podatek każdej listy osobno (`_split_months`).
    await _split_months(key, rows, assignments, not_district, common, base["names"], judge_id)
    # Kary za bomby - ten sam rachunek co ekran miesiaca (`_apply_penalties`).
    bombed = [
        pair for pair in base.get("bombed", []) if not judge_id or pair[0].judge_id == str(judge_id)
    ]
    # Bomby bez obsady liczą się w miesiącu swojej daty (07.10.2026).
    for bomb in base.get("unlinked_bombs", []):
        if judge_id and bomb.judge_id != str(judge_id):
            continue
        day = SB.pl_day(bomb.match_at)
        stub = SimpleNamespace(
            judge_id=bomb.judge_id,
            match_at=datetime.combine(day, datetime.min.time()) if day else None,
        )
        bombed.append((stub, bomb))
    _month_penalties(rows, district, bombed, common)
    if include_clubs and club_paid:
        rows = _merge_months(
            rows,
            E.monthly_totals(
                [item for item in assignments if item.match_key in club_paid],
                **common,
            ),
        )
    return rows


def _month_penalties(rows: list[dict], district: list, bombed: list, common: dict) -> None:
    """
    Kary za bomby w siatce miesiecy - kafel ma pokazac to, co ekran miesiaca.

    Liczymy tylko miesiace z kara (zwykle zadnego), kazdy jednym przebiegiem
    silnika. 12.10.2026: kara pomniejsza brutto, wiec miesiac dostaje roznice
    WSZYSTKICH kwot (brutto, koszty, podatek, netto, razem), nie samego razem.
    """
    if not bombed:
        return
    by_month: dict[tuple[int, int], list] = {}
    for assignment, bomb in bombed:
        if not bomb.penalty or assignment.match_at is None:
            continue
        day = assignment.match_at.date()
        by_month.setdefault((day.year, day.month), []).append((assignment, bomb))
    for row in rows:
        pairs = by_month.get((row["year"], row["month"]))
        if not pairs:
            continue
        start, end = month_range(row["year"], row["month"])
        entries = E.settle_judges(district, date_from=start, date_to=end, **common)
        before = E.totals_of(entries)
        fake_rows = [
            {"judge_id": assignment.judge_id, "bomb_id": bomb.bomb_id, "penalty": bomb.penalty}
            for assignment, bomb in pairs
        ]
        applied = sum(item["applied"] for item in _apply_penalties(entries, fake_rows).values())
        after = E.totals_of(entries)
        for field in ("gross", "costs", "taxable", "net", "total"):
            row[field] = round(row[field] + after[field] - before[field], 2)
        row["tax"] = row["tax"] + after["tax"] - before["tax"]
        row["penalty"] = round(applied, 2)


class ForecastMatch(BaseModel):
    match_id: str
    code: str
    when: str
    role: Optional[str] = None
    city: Optional[str] = None
    hall: Optional[str] = None
    teams: Optional[str] = None
    #: Opcjonalne (telefon od 25.11.2026): faktyczny gospodarz i gosc (po zamianie
    #: stron). Stary telefon ich nie wysyla - wtedy gospodarz z napisu `teams`.
    host: Optional[str] = None
    guest: Optional[str] = None
    round: Optional[str] = None
    series: Optional[str] = None


class ForecastRequest(BaseModel):
    province: str
    judge_id: str
    year: Optional[int] = None
    month: Optional[int] = None
    matches: list[ForecastMatch] = []


async def _forecast_assignments(
    key: str, judge_id: str, items: list[ForecastMatch]
) -> list[E.Assignment]:
    """
    Przyszłe mecze z telefonu, których serwer nie zna -> obsady do rachunku
    (reguły doboru: `settlement_forecast_rules`).

    Kilometry według reguły z `national_lookup_rules` (30.09.2026): mecz
    okręgowy - to samo miasto, tabela okręgu (wersja z dnia meczu), tabela
    ZPRP; mecz centralny - to samo miasto, tabela ZPRP. Gdy tabele milczą -
    z wcześniejszego meczu tego sędziego w tej samej miejscowości. Google nie
    pytamy: ekran czeka na odpowiedź, a prognoza ma być szybka. Mecz bez
    kilometrów pokaże się jako „brak dojazdu", tak jak każdy inny.
    """
    import json

    from app import national_lookup_rules as NL
    from app import settlement_forecast_rules as F
    from app.db import okreg_distances
    from app.national_distances import load_national_pairs
    from app.province_settlement_sync import _own_prefixes
    from app.settlement_distances import VersionedDistanceIndex, normalize_city

    base = await _base(key)
    mine = [item for item in base["assignments"] if item.judge_id == str(judge_id)]
    # Mecz z nieobecnością z Rejestru serwer ZNA - prognoza nie może go wskrzesić
    # jako płatnego tylko dlatego, że wciąż stoi w terminarzu telefonu.
    bombed = [pair[0] for pair in base.get("bombed", []) if pair[0].judge_id == str(judge_id)]
    # An old phone schedule must not resurrect a match just handed over on the
    # market. Inactive official rows are authoritative removal receipts.
    removed = await database.fetch_all(select(province_settlement_matches.c.match_key).where(
        province_settlement_matches.c.province == key,
        province_settlement_matches.c.judge_id == str(judge_id),
        province_settlement_matches.c.active.is_(False),
    ))
    picked = F.pick_forecast(
        [item.model_dump() for item in items],
        known_ids={F.match_id_of(item.match_key) for item in [*mine, *bombed]}
            | {F.match_id_of(row["match_key"]) for row in removed},
        own_prefixes=await _own_prefixes(key),
        now=_now(),
    )
    if not picked:
        return []

    # Miasto DZISIEJSZE (lista okręgu) przed najczęstszym z obsad: od 06.11.2026
    # rozliczone mecze trzymają dawne miasto (`settlement_home_lock`), więc po
    # przeprowadzce najczęstsze byłoby jeszcze stare, a przyszłe mecze liczą się
    # już z nowego.
    row = await database.fetch_one(
        select(province_settlement_judges.c.home_city).where(
            and_(
                province_settlement_judges.c.province == key,
                province_settlement_judges.c.judge_id == str(judge_id),
            )
        )
    )
    home = str(row["home_city"] or "").strip() if row else ""
    if not home:
        homes = [item.home_city for item in mine if item.home_city]
        home = max(set(homes), key=homes.count) if homes else ""

    from app.settlement_home_lock import fold_city

    known_km: dict[str, float] = {}
    for item in mine:
        # Kilometry z historii tylko z tego samego miasta zamieszkania.
        if item.distance_km is not None and item.city and fold_city(item.home_city) == fold_city(home):
            known_km.setdefault(normalize_city(item.city)[0], float(item.distance_km))

    distance_row = await database.fetch_one(
        select(okreg_distances.c.content).where(okreg_distances.c.province.in_(spellings(key)))
    )
    content = distance_row["content"] if distance_row else None
    if isinstance(content, str):
        try:
            content = json.loads(content)
        except Exception:
            content = None
    book = VersionedDistanceIndex(content)
    national = await load_national_pairs()

    managed = await _managed_prefixes(key)
    out: list[E.Assignment] = []
    for item in picked:
        km, source = None, "none"
        city_key = normalize_city(item["city"])[0] if item["city"] else ""
        if home and item["city"]:
            central = R.is_central_level_competition(item["code"])
            table_km = None if central else book.lookup(home, item["city"], item["match_at"].date())
            hit = NL.pick_distance(
                central,
                home=home,
                city=item["city"],
                table_km=table_km,
                national=national,
                province=key,
            )
            if hit is not None:
                km, source = hit
            elif city_key in known_km:
                km, source = known_km[city_key], "history"
        out.append(
            E.Assignment(
                match_key=item["match_key"],
                judge_id=str(judge_id),
                match_at=item["match_at"],
                match_code=item["code"],
                role=item["role"],
                origin=F.FORECAST_ORIGIN,
                city=item["city"],
                hall=item["hall"],
                home_city=home,
                teams=item["teams"],
                round_text=item["round_text"],
                series_text=item["series_text"],
                distance_km=km,
                distance_source=source,
                province_field=item["role"] == R.ROLE_FIELD
                and R.province_pays_field(item["code"], managed, item["match_at"]),
            )
        )
    # Platnik i reczna decyzja o wspolnym dojezdzie - ta sama regula co obsady
    # z bazy (`annotate_trips`), liczona tylko dla kilku doslanych meczow.
    from app.province_settlement_trips import annotate_forecast

    await annotate_forecast(
        key,
        str(judge_id),
        out,
        central_versions=base["central_versions"],
        province_versions=base["province_versions"],
        now=_now(),
        hosts={item["match_key"]: item["host"] for item in picked if item.get("host")},
        guests={item["match_key"]: item["guest"] for item in picked if item.get("guest")},
    )
    return out



_ROUTE_TABLE_MEMORY: dict = {}


async def _route_map(key: str, rows: list[dict]) -> dict:
    """
    Współrzędne końców tras do mapy przejazdu w panelu (z pamięci, bez Google)
    i wersja tabeli okręgu - skąd wzięły się kilometry. Błąd = mapa bez
    współrzędnych, nigdy błąd szczegółów sędziego.
    """
    import json
    import time

    from app import national_place_rules as NP
    from app import settlement_route_map_rules as RM
    from app.db import okreg_distances
    from app.settlement_distances import pick_distance_table

    try:
        result = RM.build_route_map(rows, NP.default_gazetteer(), key)
    except Exception:
        result = {"home_city": "", "home": None, "points": {}}
    result["table_version"] = None
    result["table_versions"] = {}
    result["shapes"] = await _route_shapes(key, rows)
    try:
        content = None
        stamp = time.monotonic()
        cached = _ROUTE_TABLE_MEMORY.get(key)
        if cached and stamp - cached[0] < 120:
            content = cached[1]
        else:
            got = await database.fetch_one(
                select(okreg_distances.c.content).where(okreg_distances.c.province.in_(spellings(key)))
            )
            content = got["content"] if got else None
            if isinstance(content, str):
                content = json.loads(content)
            _ROUTE_TABLE_MEMORY[key] = (stamp, content)
        if isinstance(content, dict):
            result["table_version"] = str(content.get("validFrom") or "") or None
            for row in rows:
                if row.get("distance_source") == "table" and row.get("day"):
                    picked = pick_distance_table(content, row["day"])
                    version = str((picked or {}).get("validFrom") or "") if isinstance(picked, dict) else ""
                    if version:
                        result["table_versions"][row["match_key"]] = version
    except Exception:
        pass
    return result



async def _route_shapes(key: str, rows: list[dict]) -> dict:
    """match_key -> zakodowana geometria najkrótszej trasy Google (tylko źródło Google), z Atlasu tras."""
    from app.db import route_atlas
    from app.national_place_rules import province_slug
    from app.settlement_distances import normalize_city

    slug = province_slug(key)
    wanted: dict[str, list[str]] = {}
    for row in rows:
        if row.get("distance_source") != "google" or not row.get("home_city") or not row.get("city"):
            continue
        pair = f"{normalize_city(row['home_city'])[0]}|{slug}>{normalize_city(row['city'])[0]}"
        wanted.setdefault(pair, []).append(row["match_key"])
    if not wanted:
        return {}
    out: dict[str, str] = {}
    try:
        keys = list(wanted)
        for start in range(0, len(keys), 500):
            found = await database.fetch_all(
                select(route_atlas.c.pair_key, route_atlas.c.encoded).where(
                    route_atlas.c.pair_key.in_(keys[start:start + 500])
                )
            )
            for item in found:
                if not item["encoded"]:
                    continue
                for match_key in wanted.get(item["pair_key"], []):
                    out[match_key] = item["encoded"]
    except Exception:
        return {}
    return out


async def _forecast_guard(payload: "ForecastRequest") -> str:
    key = require_province(payload.province)
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    return key


@router.post("/me/forecast", summary="Moje rozliczenie z prognozą przyszłych meczów z telefonu")
async def mine_forecast(payload: ForecastRequest):
    """
    `/me` z przyszłymi plus mecze z telefonu, których serwer jeszcze nie ma
    (`origin: "forecast"`). Liczone RAZEM z resztą miesiąca, bo koszty, próg
    200 zł i turnieje idą od całego miesiąca sędziego. Obsady ZPRP - jak w
    `/me` - nigdy nie wchodzą do kwot.
    """
    key = await _forecast_guard(payload)
    if payload.year is None or payload.month is None:
        raise HTTPException(422, "Brak miesiąca prognozy")
    month_range(payload.year, payload.month)
    extra = await _forecast_assignments(key, payload.judge_id, payload.matches)
    data = await load_settlement(
        key,
        year=payload.year,
        month=payload.month,
        include_future=True,
        include_zprp=False,
        judge_ids=[payload.judge_id],
        extra=extra,
    )
    out = await _judge_payload(
        key,
        payload.judge_id,
        year=payload.year,
        month=payload.month,
        include_future=True,
        include_zprp=False,
        data=data,
    )
    out["forecast"] = len(extra)
    return out


@router.post("/months/forecast", summary="Siatka miesięcy sędziego z prognozą z telefonu")
async def months_forecast(payload: ForecastRequest):
    """`/months` sędziego (z przyszłymi i klubami) plus doklejone mecze z telefonu."""
    key = await _forecast_guard(payload)
    extra = await _forecast_assignments(key, payload.judge_id, payload.matches)
    rows = await _months_rows(
        key,
        judge_id=payload.judge_id,
        include_future=True,
        include_zprp=False,
        include_clubs=True,
        extra=extra,
    )
    return {
        "province": key,
        "judge_id": payload.judge_id,
        "include_future": True,
        "include_zprp": False,
        "include_clubs": True,
        "months": rows,
        "forecast": len(extra),
    }


@router.get("/months", summary="Sumy miesiąc po miesiącu - do siatki sezonów")
async def months(
    request: Request,
    province: str = Query(...),
    include_future: bool = Query(False),
    include_zprp: bool = Query(False, description="Dolicz obsady rozliczane przez ZPRP"),
    judge_id: Optional[str] = Query(None, description="Tylko ten sędzia (aplikacja sędziego)"),
    include_clubs: bool = Query(
        False,
        description="Dolicz mecze, które płaci klub bezpośrednio (aplikacja sędziego)",
    ),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
):
    """
    Kwoty kazdego miesiaca, w ktorym cos jest - do mapy ciepla w wyborze okresu.

    Liczy tym samym rachunkiem co `/summary` za pojedynczy miesiac, wiec kwota
    w kafelku siatki to kwota, ktora pokaze sie po kliknieciu w ten miesiac.

    ⚠ DWA PUNKTY WIDZENIA, jeden rachunek. Panel okregu pyta „ile WYPLACAM" -
    mecz klubu, ktory placi obsade sam, nie jest jego wydatkiem. Aplikacja
    sedziego pyta „ile ZARABIAM" - ten sam mecz jest jego zarobkiem, tyle ze od
    klubu. Stad `include_clubs`: domyslnie liczymy sam okreg, a aplikacja dolicza
    czesc klubowa (i pokazuje ja osobno oznaczona).

    Do 22.09.2026 nie bylo tu zadnego podzialu i obie strony dostawaly jedna
    sume liczona jednym workiem - kafel w aplikacji pokazywal wtedy 173,80 zl,
    a ekran pod nim 0,00 zl.
    """
    key = require_province(province)
    if judge_id:
        await _stats_viewer_may(key, str(judge_id).strip(), payload)
    else:
        await ensure_panel_write(
            payload,
            province=key,
            panel=PANEL_SETTLEMENTS,
            action="Odczyt miesiecy rozliczeniowych okregu",
        )
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")

    async def build() -> dict:
        rows = await _months_rows(
            key,
            judge_id=judge_id,
            include_future=include_future,
            include_zprp=include_zprp,
            include_clubs=include_clubs,
        )
        return {
            "province": key,
            "judge_id": judge_id,
            "include_future": include_future,
            "include_zprp": include_zprp,
            "include_clubs": include_clubs,
            "months": rows,
        }

    pack = await SC.packed(
        "months",
        key,
        (str(judge_id or ""), bool(include_future), bool(include_zprp), bool(include_clubs)),
        build,
    )
    return SC.respond(request, pack)


# ---------------------------------------------------------------------------
# Sezon sedziego w okresach wyplat okregu (08.10.2026)
# ---------------------------------------------------------------------------

#: Pola sum w kubelku - te same co `_entry_json`.
_SUM_FIELDS = (
    "matches", "future", "gross", "costs", "taxable", "tax", "net", "travel",
    "penalty", "penalty_left", "penalty_gross", "gross_due", "total",
)


def _with_shares(
    rows: list[dict], costs: float, tax: int, penalty_gross: float = 0.0, net: Optional[float] = None
) -> float:
    """
    Koszty, podatek, czesc kary i netto MECZU - udzial w rachunku okresu
    (`settlement_payout_ranges.match_shares`). Netto = brutto - podatek
    (- czesc kary): koszty uzyskania nie schodza z wyplaty. To samo brutto
    -> to samo netto; zwraca grosze z zaokraglen, ktore stoja przy okresie.
    """
    from app.settlement_payout_ranges import match_shares, rounding_left

    shares = match_shares(
        [float(row.get("gross") or 0) for row in rows], costs, tax, penalty_gross, net=net
    )
    for row, share in zip(rows, shares):
        row["costs_share"] = share["costs"]
        row["tax_share"] = share["tax"]
        row["penalty_share"] = share["penalty"]
        row["net_share"] = share["net"]
    return rounding_left(shares, net) if (net is not None and rows) else 0.0


def _bucket_sums(entry: dict) -> dict:
    return {field: entry.get(field) or 0 for field in _SUM_FIELDS}


def _add_sums(into: dict, more: dict) -> None:
    for field in _SUM_FIELDS:
        value = (into.get(field) or 0) + (more.get(field) or 0)
        into[field] = value if field in ("matches", "future", "tax") else round(value, 2)


async def _judge_season(
    key: str,
    judge_id: str,
    season: int,
    *,
    include_future: bool,
    extra: Optional[list[E.Assignment]] = None,
    detail: bool = True,
) -> dict:
    """
    Sezon sedziego okres po okresie - te same okresy i ten sam rachunek, co
    panel okregu (`load_settlement` z `period_id`). Dni poza okresami okregu
    ida miesiacami (`settlement_payout_ranges`).

    Rozpoznanie platnikow liczymy RAZ na sezon, z meczami calych turniejow
    (`_tournament_mates`), i podajemy do kazdego okresu - wynik jest ten sam,
    co w panelu, a sezon nie czyta tabel klubow kilkanascie razy.
    """
    from app import settlement_payout_ranges as P
    from app.province_settlement_periods import periods_for

    judge_id = str(judge_id).strip()
    start, end = P.season_span(season)
    periods, _saved = await periods_for(key)
    ranges = P.payout_ranges(periods, start, end)
    lo, hi = ranges[0]["from"], ranges[-1]["to"]

    base = await _base(key)
    mine = [item for item in base["assignments"] if item.judge_id == judge_id]
    if extra:
        mine = [*mine, *extra]
    near = [
        item
        for item in mine
        if item.match_at is not None
        and lo.toordinal() - 1 <= item.match_at.date().toordinal() <= hi.toordinal() + 1
    ]
    now = _now()
    probe = await asyncio.to_thread(E.settle_judges, [*near, *_tournament_mates(base["assignments"], near, lo, hi)], province=key, central_versions=base["central_versions"], province_versions=base["province_versions"], now=now, date_from=lo, date_to=hi, include_future=True, include_zprp=False, names=base["names"])
    by_season: dict[str, list] = {}
    for entry in probe:
        for match in entry.matches:
            if match.day is not None:
                by_season.setdefault(season_of(match.day), []).append(match)
    scope = await club_scope_many(key, by_season)

    today = now.date()
    buckets: list[dict] = []
    totals = {"district": {}, "clubs": {}}

    async def settle(item: dict, future: bool = include_future) -> Optional[dict]:
        """Rachunek jednego okresu - panelowy z pamięci albo liczony dla sędziego."""
        is_period = item["kind"] == P.PERIOD
        if item["from"] > today and not future:
            return None
        more = extra if future else None
        if is_period and not more:
            warm = SC.peek(
                "month",
                key,
                (int(item["year"]), int(item["month"]), item["id"], bool(future), False),
            )
            if warm is not None:
                return warm
        return await load_settlement(
            key,
            year=item["year"],
            month=item["month"],
            include_future=future,
            include_zprp=False,
            judge_ids=[judge_id],
            extra=more,
            period_id=item["id"] if is_period else None,
            span=None if is_period else (item["from"], item["to"]),
            scope=scope,
        )

    # Brakujące nazwisko sędziego dociągamy RAZ, zanim okresy ruszą naraz -
    # inaczej każdy okres pytałby API ZPRP o to samo równocześnie.
    if is_missing_name(base["names"].get(judge_id, ""), judge_id):
        try:
            await asyncio.wait_for(
                fill_missing_names(key, only={judge_id}, limit=1), timeout=NAME_FILL_SECONDS
            )
            base["names"].update(await _judge_names(key))
        except Exception as exc:  # nazwisko to wygoda - nie zatrzymuje rozliczenia
            logger.info("[settlement] %s: nazwisko %s: %s", key, judge_id, exc)

    from app import settlement_home_lock as HL

    home_now = await HL.current_home(key, judge_id)
    from app.settlement_home_history import load as load_home_history
    from app.settlement_home_rules import timeline as home_timeline

    home_entries = (await load_home_history(key, judge_id)).get(str(judge_id).strip()) or []

    # Okresy liczą się równolegle - czekanie na bazę (podziały, podpowiedzi)
    # nakłada się, zamiast iść okres po okresie (08.10.2026: ekran ma się
    # otwierać bez zacinki).
    settled = await asyncio.gather(*(settle(item) for item in ranges))

    for item, data in zip(ranges, settled):
        is_period = item["kind"] == P.PERIOD
        bucket = {
            "id": item["id"],
            "kind": item["kind"],
            "from": item["from"].isoformat(),
            "to": item["to"].isoformat(),
            "year": item["year"],
            "month": item["month"],
            "payout_date": item["payout_date"].isoformat() if item["payout_date"] else None,
            "label": item["label"],
            "period_kind": item["period_kind"],
            "current": item["from"] <= today <= item["to"],
            "district": _bucket_sums({}),
            "clubs": {**_bucket_sums({}), "names": []},
            "off": 0,
        }
        if data is not None:
            payload = await _judge_payload(
                key,
                judge_id,
                year=item["year"],
                month=item["month"],
                include_future=include_future,
                include_zprp=False,
                data=data,
                solo=set(),
                period_id=item["id"] if is_period else None,
            )
            entry = payload["entry"]
            club = payload["outside_district"]["entry"]
            district_left = _with_shares(
                entry.get("rows") or [], entry["costs"], entry["tax"],
                entry.get("penalty_gross") or 0, net=entry["net"],
            )
            club_left = _with_shares(club.get("rows") or [], club["costs"], club["tax"], net=club["net"])
            bucket["district"] = {**_bucket_sums(entry), "rounding": district_left}
            bucket["clubs"] = {
                **_bucket_sums(club),
                "rounding": club_left,
                "names": [c["club_name"] for c in payload["outside_district"]["clubs"] if c.get("club_name")],
            }
            # Okres w toku z meczami jeszcze przed nami: rachunek SAMYCH
            # rozegranych - dokładnie to, co „Moje rozliczenie" pokazuje
            # w trybie Rozegrane. Podatek nie jest liniowy (próg 200 zł, pełne
            # złote), więc „otrzymane" nie może być kawałkiem kwoty docelowej.
            played_data = (
                await settle(item, future=False)
                if include_future and entry.get("future") and item["from"] <= today
                else None
            )
            if played_data is not None:
                done = (await _judge_payload(
                    key,
                    judge_id,
                    year=item["year"],
                    month=item["month"],
                    include_future=False,
                    include_zprp=False,
                    data=played_data,
                    solo=set(),
                    period_id=item["id"] if is_period else None,
                ))["entry"]
                done_rows = done.get("rows") or []
                done_left = _with_shares(
                    done_rows, done["costs"], done["tax"], done.get("penalty_gross") or 0, net=done["net"],
                )
                got = {(r.get("match_key"), r.get("role")): r["net_share"] for r in done_rows}
                for row in entry.get("rows") or []:
                    if not row.get("future"):
                        row["played_net_share"] = got.get((row.get("match_key"), row.get("role")), row["net_share"])
                bucket["played"] = {**_bucket_sums(done), "rounding": done_left}
            bucket["off"] = len(payload["zprp"])
            # Z jakiego miasta liczono dojazdy okresu i czy to już rozliczone
            # (06.11.2026, `settlement_home_lock`) - aplikacja tłumaczy tym
            # sędziemu, czemu po przeprowadzce stary okres ma dawną trasę.
            bucket["home"] = HL.home_story(entry.get("rows") or [], home_now)
            if detail:
                bucket["detail"] = payload
        _add_sums(totals["district"], bucket["district"])
        _add_sums(totals["clubs"], bucket["clubs"])
        buckets.append(bucket)

    seasons = sorted(
        {
            s
            for s in (season_start_year(item.match_at) for item in mine if item.match_at)
            if s is not None
        }
        | {season_start_year(today), int(season)}
    )
    return {
        "province": key,
        "judge_id": judge_id,
        "season": int(season),
        "season_label": season_label_short(season),
        # „periods" - okreg placi wedlug wlasnych okresow (choc czesc dni moze
        # isc miesiacami); „months" - same miesiace kalendarzowe.
        "mode": "periods" if any(b["kind"] == P.PERIOD for b in buckets) else "months",
        "include_future": include_future,
        "generated_at": now.isoformat(),
        "seasons": seasons,
        # Miasto zamieszkania z dzisiejszej listy okręgu - z niego liczą się
        # mecze jeszcze nierozliczone (06.11.2026).
        "home_current": home_now or None,
        # Zmiany miejsca zamieszkania zapisane przez okręg: [{city, from, to}],
        # ostatni odcinek to miasto dzisiejsze. Pusto, gdy okręg nic nie zapisał.
        "home_history": home_timeline(home_entries, home_now) if home_entries else [],
        "buckets": buckets,
        "totals": totals,
        "forecast": len(extra or []),
    }


def _season_param(season: Optional[str]) -> int:
    text = str(season or "").strip()
    if not text:
        return season_start_year(_now().date())
    if len(text) >= 4 and text[:4].isdigit():
        return int(text[:4])
    raise HTTPException(400, "Sezon to rok jego początku, np. 2026 albo 2026/2027.")


@router.get("/me/season", summary="Mój sezon okres po okresie - te same okresy i kwoty co panel okręgu")
async def my_season(
    request: Request,
    province: str = Query(...),
    judge_id: str = Query(...),
    season: Optional[str] = Query(None, description="Rok początku sezonu (2026) albo 2026/2027; brak = bieżący"),
    include_future: bool = Query(False),
    detail: bool = Query(True, description="Mecze okresów (False = same sumy, dla kafla)"),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
):
    """
    Jedno źródło dla wszystkich ekranów sędziego (08.10.2026): kafel
    „Moje rozliczenie okręgowe", Moje rozliczenie i Podsumowanie ryczałtów.

    Kwota okresu to dokładnie kwota z Zestawienia okręgu. Mecze, które płaci
    klub bezpośrednio, są OSOBNO (`clubs`) z własnym podatkiem - nie wchodzą
    do kwoty okręgu. Mecze bez kwot (ZPRP, „Nie obciążaj klubów",
    nieobecności) - w `detail.zprp`.
    """
    key = require_province(province)
    # Cudzy sezon - tylko admin i obsadowy okręgu (ta sama reguła co statystyki).
    await _stats_viewer_may(key, str(judge_id).strip(), payload)
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    start = _season_param(season)

    async def build() -> dict:
        return await _judge_season(key, judge_id, start, include_future=include_future, detail=detail)

    pack = await SC.packed(
        "judge_season", key, (str(judge_id).strip(), start, bool(include_future), bool(detail)), build
    )
    return SC.respond(request, pack)


class SeasonForecastRequest(BaseModel):
    province: str
    judge_id: str
    season: Optional[str] = None
    detail: bool = True
    matches: list[ForecastMatch] = []


@router.post("/me/season/forecast", summary="Mój sezon z prognozą przyszłych meczów z telefonu")
async def my_season_forecast(
    payload: SeasonForecastRequest,
    jwt: Optional[dict] = Depends(get_optional_jwt_payload),
):
    """`/me/season` z przyszłymi plus mecze z telefonu, których serwer jeszcze nie zna."""
    key = require_province(payload.province)
    await _stats_viewer_may(key, str(payload.judge_id).strip(), jwt)
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    extra = await _forecast_assignments(key, payload.judge_id, payload.matches)
    return await _judge_season(
        key,
        payload.judge_id,
        _season_param(payload.season),
        include_future=True,
        extra=extra or None,
        detail=payload.detail,
    )


@router.get("/me/people", summary="Sędziowie okręgu z rozliczeniami - do podglądu admina")
async def season_people(
    province: str = Query(...),
    season: Optional[str] = Query(None),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
):
    """
    Lista do przełącznika „widok sędziego" (08.10.2026): kto w okręgu ma
    obsady w sezonie, z nazwiskiem i liczbą meczów. Tylko admin i obsadowy
    okręgu - zwykły sędzia nie przegląda cudzych rozliczeń.
    """
    key = require_province(province)
    own = str((payload or {}).get("judge_id") or "").strip()
    if not own:
        raise HTTPException(401, "Zaloguj się ponownie, żeby przeglądać sędziów okręgu.")
    from app.match_market import viewer_may_inspect

    if not await viewer_may_inspect(own, key):
        raise HTTPException(403, "Podgląd sędziów okręgu ma tylko admin i obsadowy okręgu.")
    if not await module_enabled(key, "settlements"):
        raise HTTPException(403, "Moduł Rozliczeń nie jest włączony w tym okręgu")
    from app import settlement_payout_ranges as PR

    start, end = PR.season_span(_season_param(season))
    base = await _base(key)
    counts: dict[str, int] = {}
    for item in [*base["assignments"], *(pair[0] for pair in base.get("bombed", []))]:
        if item.match_at is not None and start <= item.match_at.date() <= end:
            counts[item.judge_id] = counts.get(item.judge_id, 0) + 1
    names = base["names"]
    # Zdjęcia z listy sędziów okręgu - arkusz pokazuje twarze, a nie same
    # numery (08.10.2026). Brak zdjęcia = pusty napis, telefon rysuje inicjały.
    photos: dict[str, str] = {}
    if counts:
        rows = await database.fetch_all(
            select(province_judges.c.judge_id, province_judges.c.photo_url).where(
                province_judges.c.judge_id.in_(list(counts))
            )
        )
        for row in rows:
            data = dict(row._mapping) if hasattr(row, "_mapping") else dict(row)
            photo = str(data.get("photo_url") or "").strip()
            if photo:
                photos[str(data["judge_id"])] = photo
    people = [
        {
            "judge_id": judge_id,
            "name": E.display_judge_name(names.get(judge_id, "")) or judge_id,
            "matches": n,
            "photo_url": photos.get(judge_id, ""),
        }
        for judge_id, n in counts.items()
    ]
    people.sort(key=lambda p: E._sort_name(p["name"]))
    return {"province": key, "season": start.year, "people": people}


# ---------------------------------------------------------------------------
# Odswiezanie
# ---------------------------------------------------------------------------

class RefreshRequest(BaseModel):
    province: str
    username: Optional[str] = None
    password: Optional[str] = None
    with_outside: bool = True
    #: Reczne puszczenie z panelu: sprawdz, czy kazdy sezon byl chociaz raz
    #: pobrany w calosci, i nadrob brakujace. Automatyczne odswiezenie z ekranu
    #: sedziego tego NIE wysyla - pobiera tylko biezacy sezon. Patrz
    #: `settlement_seasons.plan_seasons`.
    full_check: bool = False


#: Zadania w tle trzymamy w zbiorze - asyncio trzyma do nich tylko slaba
#: referencje i porzucony task potrafi zniknac w polowie pobierania.
_BACKGROUND: set = set()


@router.post("/refresh", summary="Wymuś odświeżenie danych okręgu (w tle)")
async def refresh(payload: RefreshRequest):
    """
    Zaczyna pobieranie W TLE i od razu oddaje numer przebiegu.

    Pelne pobranie okregu to kilkaset zapytan do ZPRP i trwa minuty - czekanie
    na nie w jednym zapytaniu HTTP konczylo sie przekroczeniem czasu po stronie
    telefonu. Klient sledzi przebieg przez `/status` (`last_run.id`).
    """
    key = require_province(payload.province)
    if not (await module_enabled(key, "stats") or await module_enabled(key, "settlements")):
        raise HTTPException(403, "Żaden moduł okręgowy nie jest włączony w tym okręgu")

    now = _now()
    previous = await last_run(key)
    if previous and run_is_active(
        previous.get("started_at"),
        previous.get("finished_at"),
        now,
        previous.get("heartbeat_at"),
    ):
        return {"province": key, "started": False, "running": True, "run_id": previous.get("id")}

    with_credentials = bool(payload.username and payload.password)
    if previous and not with_credentials:
        left = cooldown_left(previous.get("finished_at"), previous.get("ok"), now)
        if left is not None:
            minutes = max(1, round(left.total_seconds() / 60))
            # Zadnej cichej blokady: klient dostaje zdanie do pokazania.
            return {
                "province": key,
                "started": False,
                "running": False,
                "run_id": previous.get("id"),
                "message": f"Dane odświeżono przed chwilą - kolejne odświeżenie możliwe za {minutes} min.",
            }

    run_id = await start_run(key, "manual")
    task = asyncio.create_task(
        refresh_province(
            key,
            username=payload.username,
            password=payload.password,
            kind="manual",
            with_outside=payload.with_outside,
            full_check=payload.full_check,
            run_id=run_id,
        )
    )
    _BACKGROUND.add(task)
    task.add_done_callback(_BACKGROUND.discard)
    return {"province": key, "started": True, "running": True, "run_id": run_id}


# ---------------------------------------------------------------------------
# Statystyki sedziego (BEZ pieniedzy)
# ---------------------------------------------------------------------------
#
# Osobny router, bo to osobny modul i osobne uprawnienie. Kwot tu NIE MA i nie
# wolno ich tu dolozyc - sedzia oglada swoje obciazenie, nie swoj rachunek.

stats_router = APIRouter(prefix="/province/stats", tags=["province_stats"])


def _season_of(day: Optional[date]) -> str:
    # Sezon od SIERPNIA, jak rozliczenia i porownanie (`season_rules`, 08.10.2026);
    # wczesniej statystyki lamaly sezon we wrzesniu i sierpniowe mecze laly
    # sie do innego sezonu niz na ekranie rozliczen.
    return season_of(day) if day else ""


async def season_load(
    province: str,
    judge_ids: Optional[Iterable[str]] = None,
    season: Optional[str] = None,
) -> dict[str, dict[str, int]]:
    """
    Boisko i stolik w bieżącym sezonie dla sędziów okręgu - reguła w
    `app/judge_season_load.py`. Bez `judge_ids` liczy cały okręg.

    Źródłem jest rejestr rozliczeń, więc liczba zmienia się po przebiegu
    odświeżania (dobowym albo ręcznym z panelu), a nie w chwili obsady.
    """
    key = canonical(province)
    if not key:
        return {}
    cond = [
        province_settlement_matches.c.province == key,
        province_settlement_matches.c.active.is_(True),
    ]
    if judge_ids is not None:
        ids = sorted({str(j).strip() for j in judge_ids if str(j or "").strip()})
        if not ids:
            return {}
        cond.append(province_settlement_matches.c.judge_id.in_(ids))
    rows = await database.fetch_all(
        select(
            province_settlement_matches.c.judge_id,
            province_settlement_matches.c.match_at,
            province_settlement_matches.c.match_code,
            province_settlement_matches.c.role,
        ).where(and_(*cond))
    )
    return L.tally([dict(r) for r in rows], now=_now(), season=season)


#: Zamyka furtkę dla żądań `/province/stats/me` BEZ tokenu. Aplikacje sprzed
#: 23.09.2026 pytają bez nagłówka, więc do czasu ich wygaśnięcia takie żądanie
#: tylko zostawia ostrzeżenie `[stats_guard]` w logu.
STATS_STRICT_ENV = "STATS_ME_STRICT"


async def _stats_viewer_may(key: str, judge_id: str, payload: Optional[dict]) -> None:
    """
    Cudze statystyki ogląda admin i obsadowy okręgu (podgląd sędziego na
    Giełdzie meczów). Każdy inny tylko własne.
    """
    if payload is None:
        if os.getenv(STATS_STRICT_ENV, "").strip().lower() in {"1", "true", "tak", "yes", "on"}:
            raise HTTPException(401, "Zaloguj się ponownie, żeby zobaczyć statystyki.")
        logger.warning("[stats_guard] powod=brak_tokenu province=%s judge=%s", key, judge_id)
        return
    own = str(payload.get("judge_id") or "").strip()
    if own and own == judge_id:
        return
    # Import w funkcji - `match_market` ciągnie za sobą pół aplikacji.
    from app.match_market import viewer_may_inspect

    if not await viewer_may_inspect(own, key):
        raise HTTPException(403, "Statystyki innego sędziego widzi tylko obsadowy okręgu i administrator.")


@stats_router.get("/compare", summary="Sędzia na tle aktywnych sędziów okręgu")
async def compare_stats(
    province: str = Query(...),
    judge_id: str = Query(...),
    season: Optional[str] = Query(None, description="np. 2026/2027; brak = bieżący"),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
):
    """
    Boisko i stolik sędziego na tle okręgu: mediana, percentyl i anonimowy
    rozkład. Ta sama reguła liczenia co liczniki przy chętnych na Giełdzie
    (`app/judge_season_load.py`), więc liczby się zgadzają.
    """
    key = require_province(province)
    judge_id = str(judge_id).strip()
    await _stats_viewer_may(key, judge_id, payload)
    if not await module_enabled(key, "stats"):
        raise HTTPException(403, "Moduł Statystyk nie jest włączony w tym okręgu")
    label = season or season_of(_now())
    counts = await season_load(key, season=label)
    return {"province": key, "season": label, **L.compare(counts, judge_id)}


@stats_router.get("/me", summary="Moje statystyki - dla aplikacji sędziego")
async def my_stats(
    province: str = Query(...),
    judge_id: str = Query(...),
    season: Optional[str] = Query(None, description="np. 2026/2027; brak = wszystko"),
    brief: bool = Query(False, description="Same sumy, bez listy meczów - dla kafla na ekranie Więcej"),
    include_future: bool = Query(
        False,
        description="Wlicz mecze jeszcze nierozegrane - przełącznik jak w rozliczeniu",
    ),
    payload: Optional[dict] = Depends(get_optional_jwt_payload),
):
    key = require_province(province)
    await _stats_viewer_may(key, str(judge_id).strip(), payload)
    if not await module_enabled(key, "stats"):
        raise HTTPException(403, "Moduł Statystyk nie jest włączony w tym okręgu")

    rows = await database.fetch_all(
        select(province_settlement_matches).where(
            and_(
                province_settlement_matches.c.province == key,
                province_settlement_matches.c.judge_id == judge_id,
                province_settlement_matches.c.active.is_(True),
            )
        )
    )

    now = _now()
    # Nieobecnosc z Rejestru to mecz, ktorego sedzia NIE sedziowal (decyzja
    # z 08.10.2026) - nie liczy sie do statystyk. Mecze ZPRP, klubowe i „Nie
    # naliczaj" zostaja: sedzia je sedziowal, tylko okreg za nie nie placi.
    bombed_keys = {
        pair[0].match_key
        for pair in (await _base(key)).get("bombed", [])
        if pair[0].judge_id == str(judge_id)
    }
    rows = [row for row in rows if str(row["match_key"]) not in bombed_keys]
    matches: list[dict] = []
    # Lista sezonow ze WSZYSTKICH meczow, zanim odfiltrujemy wybrany. Dotad
    # liczona byla po filtrze, wiec po wyborze sezonu (aplikacja wybiera
    # najnowszy od razu) pigulki kurczyly sie do jednej i minione sezony
    # znikaly z ekranu.
    all_seasons: set[str] = set()
    for row in rows:
        when = row["match_at"]
        day = when.date() if when else None
        season_label = _season_of(day)
        if season_label:
            all_seasons.add(season_label)
        if season and season_label != season:
            continue
        code = str(row["match_code"] or "")
        matches.append({
            "match_key": str(row["match_key"]),
            "match_at": when.isoformat() if when else None,
            "day": day.isoformat() if day else None,
            "season": season_label,
            "code": code,
            "category": R.category_label(code),
            "level": R.match_level(code),
            "role": str(row["role"] or ""),
            # Kubelek statystyk: mecz okregu / stolik ligowy / reszta ligowych.
            # Liczy go JEDNO miejsce (`settlement_buckets`), zeby ekran i kafel
            # na „Wiecej" nie mialy wlasnych, rozjezdzajacych sie regul.
            "bucket": B.bucket_of(code, row["role"]),
            "origin": str(row["origin"] or ""),
            "city": str(row["city"] or ""),
            "hall": str(row["hall"] or ""),
            "teams": str(row["teams"] or ""),
            "distance_km": float(row["distance_km"]) if row["distance_km"] is not None else None,
            "future": bool(when and when > now),
        })

    # Reczne mecze z rachunkiem (np. SPARING) - sedzia je sedziowal i dostal za
    # nie pieniadze, wiec licza sie tez do statystyk. Kubelek zawsze „district".
    from app.province_manual_charges import manual_stats_rows

    for row in await manual_stats_rows(key, judge_id):
        when = row["match_at"]
        day = when.date() if when else None
        season_label = _season_of(day)
        if season_label:
            all_seasons.add(season_label)
        if season and season_label != season:
            continue
        code = str(row["match_code"] or "")
        matches.append({
            "match_key": row["match_key"],
            "match_at": when.isoformat() if when else None,
            "day": day.isoformat() if day else None,
            "season": season_label,
            "code": code,
            "category": R.category_label(code),
            "level": "district",
            "role": str(row["role"] or ""),
            "bucket": row["bucket"],
            "origin": row["origin"],
            "city": str(row["city"] or ""),
            "hall": "",
            "teams": str(row["teams"] or ""),
            "distance_km": row["distance_km"],
            "future": bool(when and when > now),
        })

    matches.sort(key=lambda m: m["match_at"] or "", reverse=True)

    seasons = sorted(all_seasons, reverse=True)
    # Co wchodzi do sum: domyslnie tylko rozegrane, z przelacznikiem takze
    # przyszle - ta sama umowa co `include_future` w rozliczeniu.
    counted = matches if include_future else [m for m in matches if not m["future"]]

    def tally(field: str) -> dict[str, int]:
        out: dict[str, int] = {}
        for item in counted:
            value = str(item.get(field) or "").strip()
            if value:
                out[value] = out.get(value, 0) + 1
        return dict(sorted(out.items(), key=lambda kv: (-kv[1], kv[0])))

    by_month: dict[str, int] = {}
    for item in counted:
        if item["day"]:
            by_month[item["day"][:7]] = by_month.get(item["day"][:7], 0) + 1

    distances = [m["distance_km"] for m in counted if m["distance_km"] is not None]

    return {
        "province": key,
        "judge_id": judge_id,
        "season": season,
        "seasons": seasons,
        "include_future": include_future,
        "totals": {
            "matches": len(counted),
            "future": sum(1 for m in matches if m["future"]),
            # `district`/`outside` mowia o ZRODLE (terminarz okregu kontra
            # lista sedziego) i zostaja dla zgodnosci ze starszymi ekranami.
            # O SZCZEBLU mowi dopiero `by_bucket` nizej.
            "district": sum(1 for m in counted if m["origin"] == "district"),
            "outside": sum(1 for m in counted if m["origin"] == "outside"),
            # Ile obsad w kazdym kubelku - z tego kafel na „Wiecej" bierze
            # liczbe zgodna z tym, co pokaze ekran po filtrze.
            "by_bucket": B.counts(counted),
            "km": round(sum(distances) * R.ROUND_TRIP, 1),
            "cities": len({m["city"] for m in counted if m["city"]}),
            "halls": len({m["hall"] for m in counted if m["hall"]}),
            "longest_km": max(distances) if distances else 0,
        },
        "by_category": tally("category"),
        "by_role": tally("role"),
        "by_level": tally("level"),
        "by_city": tally("city"),
        "by_month": dict(sorted(by_month.items())),
        # Kafel na ekranie Wiecej potrzebuje tylko sum - lista meczow sezonu
        # to najciezsza czesc odpowiedzi.
        "matches": [] if brief else matches,
    }
