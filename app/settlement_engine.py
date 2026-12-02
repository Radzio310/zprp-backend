"""
Rachunek rozliczenia: z wierszy obsady robi kwoty sedziego i kwoty okregu.

MODUL-LISC. Dostaje gotowe dane (obsady + tabele stawek) i oddaje liczby -
bez bazy, bez sieci, bez daty systemowej poza jawnie podanym `now`. Dzieki temu
caly rachunek, lacznie z regula wyjazdu zbiorczego i przelacznikiem przyszlych
meczow, chodzi w tescie.

Podzial obowiazkow:
  `settlement_rates` - ile sie nalezy za JEDEN mecz (tabele, progi, etapy),
  `settlement_engine` - jak z tych meczow powstaje miesiac sedziego.
"""

from __future__ import annotations

import calendar
import unicodedata
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from typing import Any, Iterable, Optional

from zoneinfo import ZoneInfo

from app import manual_people_rules as MP
from app import settlement_rates as R
from app.collision_rules import hall_key
from app.settlement_money import money, money_sum

_PL = ZoneInfo("Europe/Warsaw")


def _city_key(value: Any) -> str:
    """Miasto do porownania: bez ogonkow, bez interpunkcji, malymi literami."""
    text = str(value or "").split(",")[0]
    text = R.strip_dia(text).lower()
    for ch in "'\"’.":
        text = text.replace(ch, " ")
    for ch in "-–—/":
        text = text.replace(ch, " ")
    return " ".join(text.split()).strip()


@dataclass
class Assignment:
    """Jedna obsada: sedzia + mecz + rola. Odpowiednik wiersza w bazie."""

    match_key: str
    judge_id: str
    judge_name: str = ""
    match_at: Optional[datetime] = None
    match_code: str = ""
    role: str = R.ROLE_FIELD
    origin: str = "district"
    city: str = ""
    hall: str = ""
    home_city: str = ""
    teams: str = ""
    round_text: Optional[str] = None
    series_text: Optional[str] = None
    distance_km: Optional[float] = None
    distance_source: Optional[str] = None
    approved: Optional[bool] = None
    #: Stolikowy zostal przy stoliku sam - patrz `settlement_rates.triple_table_allowed`.
    triple_table: bool = False
    #: Recznie dopisany mecz z rachunkiem (`manual_charge_rules`): GOTOWY
    #: ryczalt brutto i przejazd zamiast stawki z tabeli. `None` = licz tabela.
    fixed_gross: Optional[float] = None
    fixed_travel: Optional[float] = None
    fixed_km_rate: Optional[float] = None
    #: Boiskowy II ligi powierzonej okregowi - placi go okreg, nie ZPRP
    #: (`settlement_rates.province_pays_field`). Ustawia warstwa HTTP, bo lista
    #: powierzonych lig siedzi w ustawieniach okregu.
    province_field: bool = False
    #: Numer oficjalnego dokumentu, ktory zamrozil miasto zamieszkania i dojazd
    #: (`settlement_home_lock`, 06.11.2026). None - mecz jeszcze nierozliczony.
    home_locked: Optional[str] = None
    #: Placacy za mecz (klub albo grupa budzetowa klubow, `OKREG` gdy placi okreg)
    #: - ustawia warstwa bazy (`province_settlement_trips`), silnik go nie zgaduje.
    #: None = nieznany: taki mecz nie skleja sie z innymi (dojazd osobno).
    payer: Optional[str] = None
    #: Reczna decyzja o dojezdzie TEJ obsady: "together" (bez wlasnego dojazdu)
    #: albo "separate" (wlasny dojazd). None = decyduje automat.
    trip_mode: Optional[str] = None
    #: Tryb podatku osoby (`manual_people_rules`): "judge" | "gross" | "net".
    #: Osoby dodane recznie (bez numeru ZPRP) moga miec kwote bez potracen.
    tax_mode: str = "judge"
    #: Ile dni obecnosci placi dojazd (turniej reczny: dojazd raz na dzien).
    travel_days: int = 1
    #: Opis pozycji recznej dla ekranu (turniej: nazwa, dni, mecze, stawka).
    manual_info: Optional[dict] = None


def _zprp_reason(assignment: "Assignment") -> Optional[str]:
    """
    Powod rozliczenia przez ZPRP - nigdy dla recznego meczu z gotowa kwota:
    okreg sam go dopisal i sam za niego placi, niezaleznie od wpisanego numeru.
    """
    if assignment.fixed_gross is not None:
        return None
    return R.zprp_settlement_reason(
        assignment.match_code,
        R.canonical_role(assignment.role),
        province_field=assignment.province_field,
    )


@dataclass
class SettledMatch:
    """Jeden mecz po przeliczeniu."""

    match_key: str
    judge_id: str
    match_at: Optional[datetime]
    day: Optional[date]
    match_code: str
    category: str
    level: str
    role: str
    origin: str
    city: str
    home_city: str
    teams: str
    distance_km: Optional[float]
    distance_source: Optional[str]
    km_rate: float
    gross: float
    travel: float
    travel_shared: bool
    future: bool
    approved: Optional[bool]
    stage: Optional[str] = None
    stage_guessed: bool = False
    status: str = "computed"
    #: Powod z `settlement_rates.zprp_settlement_reason`, gdy te obsade rozlicza
    #: ZPRP. W rachunku widac go tylko wtedy, gdy panel doliczyl takie obsady
    #: przelacznikiem - wiersz dostaje wtedy znacznik.
    zprp_reason: Optional[str] = None
    #: Ryczałt policzony x3, bo stolikowy został sam.
    triple_table: bool = False
    #: Znacznik turnieju dzieci - wspolny dla wszystkich meczow tego dnia w tej
    #: samej hali. Listy sklejaja po nim jedna karte turnieju.
    tournament_key: Optional[str] = None
    #: Ile meczow liczy ten turniej (1 = mecz poza turniejem).
    tournament_size: int = 1
    #: Stawke za ten mecz zaplacil pierwszy mecz turnieju (stare wersje stawek).
    rate_shared: bool = False
    #: Hala - tylko do sklejania turnieju (`_tournament_groups`). Na wydruk i do
    #: tabeli odleglosci idzie wylacznie `city`.
    hall: str = ""
    #: Podpowiedz „zdjac?" - z tych rozgrywek innego okregu zdejmowano juz mecze
    #: (`settlement_exclusion_rules.hint`). Sam mecz zostaje w rozliczeniu.
    exclude_hint: Optional[str] = None
    #: Dokument, ktory zamrozil miasto zamieszkania i dojazd (`Assignment.home_locked`).
    home_locked: Optional[str] = None
    #: Wyjazd zbiorczy zwyklych meczow (25.11.2026, `_mark_day_trips`). Pola
    #: widac w odpowiedzi HTTP, zeby panel pokazal stan sytuacji do scalenia.
    #: Czy mecz moze brac udzial w regule (zwykly, od `TRIP_SHARE_SINCE`).
    trip_eligible: bool = True
    payer: Optional[str] = None
    #: Dowolny mecz tego dnia w tej miejscowosci u tego sedziego, ktory tez moze
    #: byc scalony - „sytuacja do scalenia".
    trip_candidate: bool = False
    trip_group: Optional[str] = None
    #: "auto" | "together" | "separate" - reczna decyzja albo automat.
    trip_mode: str = "auto"
    #: "own" (ma wlasny dojazd) | "shared" (jedzie na dojezdzie innego meczu)
    #: | "none" (bez dojazdu: brak kilometrow).
    trip_result: Optional[str] = None
    #: "same-payer" | "different-payers" | "unknown-payer" | "manual-together"
    #: | "manual-separate"; None poza sytuacja do scalenia.
    trip_reason: Optional[str] = None
    #: Tryb podatku osoby, dni dojazdu i opis pozycji recznej (turniej) - patrz `Assignment`.
    tax_mode: str = "judge"
    travel_days: int = 1
    manual_info: Optional[dict] = None


@dataclass
class JudgeSettlement:
    """Miesiac jednego sedziego - jeden wiersz zestawienia zbiorczego."""

    judge_id: str
    judge_name: str
    matches: list[SettledMatch] = field(default_factory=list)

    #: Osoba dodana recznie (bez numeru ZPRP) i jej tryb podatku.
    manual_person: bool = False
    tax_mode: str = "judge"

    gross: float = 0
    #: Koszty i podstawa: pelne zlote u okregu, z groszami na rachunku ZPRP.
    costs: float = 0
    taxable: float = 0
    tax: int = 0
    net: float = 0
    travel: float = 0
    total: float = 0

    match_count: int = 0
    future_count: int = 0
    missing_distance: int = 0
    missing_rate: int = 0
    guessed_stage: int = 0
    #: Podział na listy sędziowskie (`settlement_split_rules.list_badge`) -
    #: dokłada go `province_settlements.load_settlement`; silnik go nie liczy.
    split: Optional[dict] = None
    #: Kara za bombę potrącona z wypłaty w tym okresie i reszta, której nie było
    #: z czego potrącić (`settlement_bombs`). `total` jest już PO karze.
    penalty: float = 0
    penalty_left: float = 0
    #: 12.10.2026 - kara POMNIEJSZA BRUTTO (`settlement_bombs.penalize`):
    #: `gross_due` to brutto przed karą (None = bez kary), `penalty_gross` -
    #: ile kara zabrała z brutto. `gross`, `costs`, `tax`, `net` są już PO karze.
    gross_due: Optional[float] = None
    penalty_gross: float = 0

    def __post_init__(self) -> None:
        if MP.is_person_id(self.judge_id):
            self.manual_person = True


def _is_future(when: Optional[datetime], now: datetime) -> bool:
    if when is None:
        # Mecz bez terminu nie jest „przyszly" - jest niekompletny. Traktujemy
        # go jak rozegrany, zeby nie znikal z rozliczenia przez brak daty.
        return False
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when > now


def _local_day(item: "SettledMatch") -> Optional[date]:
    """Dzien meczu w czasie POLSKIM. `match_at` to prawdziwy UTC - mecz o 0:30
    w nocy wypadalby w UTC dzien wczesniej i odklejal od reszty turnieju."""
    if item.match_at is None:
        return item.day
    when = item.match_at
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return when.astimezone(_PL).date()


def _trip_kind(code: Any) -> Optional[str]:
    if R.is_children_competition(code):
        return "dz"
    if R.is_regional_youth_competition(code):
        return "mr"
    return None


def _tournament_groups(
    matches: list[SettledMatch],
) -> dict[tuple[str, str, str, str], list[SettledMatch]]:
    """Turnieje: rodzaj + sedzia + DZIEN + hala (bez hali: miasto).

    Dzien dzieci i dzien mlodzikow regionalnych to w praktyce turniej:
    kilka spotkan pod rzad w jednej hali, na ktore sedzia przyjechal raz.
    Rodzaje sa w kluczu osobno, bo rozliczaja sie inaczej (patrz nizej).

    ⚠ NIE dzielimy po plci. DzM i DzK (albo MłMR i MłKR) tego samego dnia w tej
    samej hali to JEDEN turniej - decyzja uzytkownika z 13.09.2026.

    ⚠ Granica to CALY DZIEN (polski), nie przerwa miedzy meczami. Stawka i
    dojazd musza grupowac sie identycznie, inaczej jedna stawka szla z dwoma
    dojazdami.

    ⚠ HALA, nie samo miasto (29.09.2026): dwie hale w jednym miescie to dwa
    wyjazdy. Mecz bez nazwy hali sklejamy po miescie - lepiej jeden dojazd za
    duzo scalony niz sedzia bez zadnego rozpoznania.

    Ta sama regula stoi w `BAZA/utils/tripTravel.ts` i w `mergeTripTravel`
    w BAZA_web - rozjazd oznaczalby, ze aplikacja sedziego i zestawienie okregu
    placa za co innego.
    """
    groups: dict[tuple[str, str, str, str], list[SettledMatch]] = {}
    for item in matches:
        kind = _trip_kind(item.match_code)
        if kind is None:
            continue
        if item.origin == "manual":
            # Reczny mecz ma kwote i dojazd ustalone z gory - nie skleja sie.
            continue
        day = _local_day(item)
        if day is None:
            # Mecz bez daty nie ma sie z czym skleic - placi po swojemu.
            continue
        city = _city_key(item.city)
        if not city:
            continue
        place = hall_key(item.hall, item.city) or city
        groups.setdefault((kind, item.judge_id, day.isoformat(), place), []).append(item)
    return groups


def _mark_tournaments(
    matches: list[SettledMatch],
    *,
    province_versions: Iterable[Any],
) -> None:
    """Dojazd raz na turniej, a przy starych stawkach - takze stawka raz.

    DOJAZD placi zawsze mecz NAJWCZESNIEJSZY z turnieju; pozostale dostaja
    znacznik `travel_shared`.

    STAWKA zalezy od wersji stawek okregu obowiazujacej w dniu meczu:

    * wersja ZNA kategorie „Dzieci" - kazdy mecz placi swoja (40 zl na Slasku
      od 01.09.2026), nie ruszamy niczego,
    * wersja jej NIE ZNA - caly turniej placi JEDNA stawke okregowa. Dotad
      kazdy mecz liczyl sie tam jak pelny mecz okregowy i trzy mecze dzieci
      wychodzily kilkaset zlotych za jeden dzien w hali.

    Znacznik turnieju (`tournament_key`) dostaja WSZYSTKIE mecze grupy, takze
    przy stawce za mecz - listy w aplikacji i na BAZA_web sklejaja po nim
    turniej w jedna karte, niezaleznie od tego, jak policzyla sie stawka.
    """
    for (kind, _judge, day_iso, place), group in _tournament_groups(matches).items():
        ordered = sorted(
            group,
            key=lambda m: (m.match_at or datetime.min.replace(tzinfo=timezone.utc), m.match_key),
        )
        first = ordered[0]
        # Przedrostek mowi klientom, jaki to turniej („dz:" dzieci, „mr:"
        # mlodzicy regionalni) - karta w liscie podpisuje sie po nim.
        key = f"{kind}:{first.judge_id}:{day_iso}:{place}"
        for item in ordered:
            item.tournament_key = key
            item.tournament_size = len(ordered)

        if len(ordered) < 2:
            continue

        for item in ordered[1:]:
            item.travel_shared = True
            item.travel = 0

        if kind != "dz":
            # Mlodzicy regionalni: wspolny TYLKO dojazd. Kazdy mecz placi pelna
            # stawke „Mlodzik" z tabeli okregu (decyzja z 29.09.2026).
            continue

        # Stawka dziecieca jest liczona OD DNIA MECZU, wiec o sposobie
        # rozliczenia decyduje wersja z dnia turnieju, nie dzisiejsza.
        provincial = R.pick_version(province_versions, first.day)
        content = (
            (provincial or {}).get("content")
            if isinstance(provincial, dict)
            else getattr(provincial, "content", None)
        )
        if R.children_rate_defined(content, first.role, first.day):
            continue

        for item in ordered[1:]:
            item.gross = 0
            item.rate_shared = True

#: Od tego dnia zwykle mecze tego samego sedziego, tego samego dnia, w tej samej
#: miejscowosci i u tego samego platnika maja JEDEN dojazd (decyzja z 25.11.2026).
#: Wczesniejsze miesiace licza sie bez zmian - sa rozliczone.
TRIP_SHARE_SINCE = date(2026, 11, 1)

MODE_AUTO = "auto"
MODE_TOGETHER = "together"
MODE_SEPARATE = "separate"
TRIP_MODES = (MODE_TOGETHER, MODE_SEPARATE)


def _clean_mode(value: Any) -> str:
    text = str(value or "").strip().lower()
    return text if text in TRIP_MODES else MODE_AUTO


def _mark_day_trips(matches: list[SettledMatch], *, enabled: bool = True) -> None:
    """
    Wyjazd zbiorczy zwyklych meczow: sedzia + DZIEN (polski) + MIEJSCOWOSC.

    Kandydat do scalenia: zwykly mecz okregowy od `TRIP_SHARE_SINCE`, z miastem
    i data, nie turniej dzieci/MlMR (te maja wlasna regule `_mark_tournaments`),
    nie reczny mecz z gotowa kwota i nie obsada rozliczana przez ZPRP. Cala doba,
    bez bufora czasowego, hala nie ma znaczenia.

    Automat: mecze tego SAMEGO platnika (`payer`) daja jeden dojazd, placi go
    najwczesniejszy z nich, ktory ma dojazd; pozostale dostaja `travel = 0`
    i `travel_shared`. Rozni platnicy i platnik nieznany - dojazdy osobno.

    Reczna decyzja wygrywa z automatem: „together" zeruje dojazd tej obsady, o ile
    w grupie zostaje ktos z wlasnym dojazdem (inaczej obsada go zachowuje:
    `manual-together-alone`), „separate" zostawia jej wlasny i wylacza ja z automatu. Dziala tez bez
    kandydata (np. drugi mecz lezy w innym okresie).
    """
    if not enabled:
        return
    groups: dict[tuple[str, str, str], list[SettledMatch]] = {}
    for item in matches:
        if not item.trip_eligible or item.origin == "manual" or item.zprp_reason:
            continue
        if _trip_kind(item.match_code) is not None:
            continue
        day = _local_day(item)
        if day is None or day < TRIP_SHARE_SINCE:
            continue
        city = _city_key(item.city)
        if not city:
            continue
        groups.setdefault((item.judge_id, day.isoformat(), city), []).append(item)

    for (judge, day_iso, city), members in groups.items():
        members.sort(
            key=lambda m: (m.match_at or datetime.min.replace(tzinfo=timezone.utc), m.match_key)
        )
        candidate = len(members) >= 2
        group_id = f"tg:{judge}:{day_iso}:{city}"
        auto: list[SettledMatch] = []
        own_travel = {id(item): item.travel for item in members}
        for item in members:
            item.trip_candidate = candidate
            item.trip_group = group_id if candidate else None
            if item.trip_mode == MODE_TOGETHER:
                item.trip_reason = "manual-together"
                _share(item)
            elif item.trip_mode == MODE_SEPARATE:
                item.trip_reason = "manual-separate" if candidate else None
                item.trip_result = "own" if item.travel else "none"
            else:
                auto.append(item)
        by_payer: dict[str, list[SettledMatch]] = {}
        for item in auto:
            if item.payer:
                by_payer.setdefault(item.payer, []).append(item)
        for item in auto:
            item.trip_result = "own" if item.travel else "none"
            if not candidate:
                continue
            if not item.payer:
                item.trip_reason = "unknown-payer"
            elif len(by_payer[item.payer]) >= 2:
                item.trip_reason = "same-payer"
            elif len(members) >= 2:
                item.trip_reason = "different-payers"
        for same in by_payer.values():
            if len(same) < 2:
                continue
            paying = next((m for m in same if m.travel), None)
            for item in same:
                if item is not paying and item.travel:
                    _share(item)
        # „together" nie moze zostawic sedziego bez zadnego dojazdu: gdy w grupie
        # nikt nie ma wlasnego, dojazd wraca do najwczesniejszej obsady z „together".
        if not any(m.travel for m in members):
            lone = next(
                (m for m in members if m.trip_mode == MODE_TOGETHER and own_travel[id(m)] > 0), None
            )
            if lone is not None:
                lone.travel = own_travel[id(lone)]
                lone.travel_shared = False
                lone.trip_result = "own"
                lone.trip_reason = "manual-together-alone"


def _share(item: SettledMatch) -> None:
    item.travel_shared = True
    item.travel = 0
    item.trip_result = "shared"


def settle_match(
    assignment: Assignment,
    *,
    province: str,
    central_versions: Iterable[Any],
    province_versions: Iterable[Any],
    now: datetime,
) -> SettledMatch:
    """Jeden mecz: stawka, kilometrowka, status."""
    when_date = assignment.match_at.date() if assignment.match_at else None
    role = R.canonical_role(assignment.role)
    if assignment.fixed_gross is not None:
        return _settle_fixed(assignment, when_date, now)
    central = R.pick_version(central_versions, when_date)
    provincial = R.pick_version(province_versions, when_date)
    central_book = (central or {}).get("content") if isinstance(central, dict) else getattr(central, "content", None)
    province_content = (provincial or {}).get("content") if isinstance(provincial, dict) else getattr(provincial, "content", None)

    level = R.match_level(assignment.match_code)
    stage_hit = R.cup_stage(assignment.match_code, assignment.round_text, assignment.series_text)
    distance = assignment.distance_km

    when = when_date or now.date()
    gross = 0.0
    km_rate = 0.0
    status = "computed"
    # Znacznik z bazy dziala tylko tam, gdzie regula na to pozwala: stolik
    # OKREGOWY w okregu, ktory ma te opcje wlaczona.
    triple = bool(assignment.triple_table) and R.triple_table_allowed(
        assignment.match_code, role, province
    )

    if distance is None:
        status = "missing-distance"
    else:
        gross = R.calculate_gross(
            code=assignment.match_code,
            role=role,
            distance_km=distance,
            when=when,
            central_book=central_book,
            province_content=province_content,
            round_text=assignment.round_text,
            series_text=assignment.series_text,
        )
        km_rate = R.kilometer_rate(
            code=assignment.match_code,
            province=province,
            province_content=province_content,
            central_book=central_book,
            when=when_date,
        )
        if gross <= 0:
            status = "missing-rate"
        elif triple:
            # Stolikowy sam przy stoliku: ryczałt x3, dojazd bez zmian.
            gross *= R.TRIPLE_TABLE_FACTOR

    return SettledMatch(
        match_key=assignment.match_key,
        judge_id=assignment.judge_id,
        match_at=assignment.match_at,
        day=when_date,
        match_code=assignment.match_code,
        category=R.category_label(assignment.match_code),
        level=level,
        role=role,
        origin=assignment.origin,
        # TYLKO miasto. Nazwa hali w tym polu psula i trase na wydruku
        # („Bystra-Hala Sportowa-Bystra"), i dopasowanie do tabeli odleglosci -
        # patrz `settlement_venues`. Mecz bez miasta ma zostac bez dojazdu.
        city=assignment.city,
        hall=assignment.hall,
        home_city=assignment.home_city,
        home_locked=assignment.home_locked,
        teams=assignment.teams,
        distance_km=distance,
        distance_source=assignment.distance_source,
        km_rate=km_rate,
        # Z groszami - stawka z tabeli bywa ulamkowa (24.09.2026).
        gross=money(gross),
        travel=R.travel_pln(distance, km_rate) if distance else 0,
        travel_shared=False,
        future=_is_future(assignment.match_at, now),
        approved=assignment.approved,
        stage=stage_hit[0] if stage_hit else None,
        stage_guessed=bool(stage_hit and not stage_hit[1]),
        status=status,
        zprp_reason=_zprp_reason(assignment),
        triple_table=triple,
        payer=assignment.payer,
        trip_mode=_clean_mode(assignment.trip_mode),
    )


def _settle_fixed(assignment: Assignment, when_date: Optional[date], now: datetime) -> SettledMatch:
    """Reczny mecz: kwota i dojazd z rekordu, bez tabel stawek."""
    travel = round(float(assignment.fixed_travel or 0), 2)
    distance = assignment.distance_km
    rate = float(assignment.fixed_km_rate or 0)
    days = max(1, int(assignment.travel_days or 1))
    if not rate and travel and distance:
        rate = round(travel / (float(distance) * R.ROUND_TRIP * days), 4)
    return SettledMatch(
        match_key=assignment.match_key,
        judge_id=assignment.judge_id,
        match_at=assignment.match_at,
        day=when_date,
        match_code=assignment.match_code,
        category=R.category_label(assignment.match_code),
        level=R.match_level(assignment.match_code),
        role=R.canonical_role(assignment.role),
        origin=assignment.origin,
        city=assignment.city,
        hall=assignment.hall,
        home_city=assignment.home_city,
        home_locked=assignment.home_locked,
        teams=assignment.teams,
        distance_km=distance,
        distance_source=assignment.distance_source,
        km_rate=rate,
        # Reczny mecz wpisany jako 150,50 zl zostaje 150,50 zl.
        gross=money(assignment.fixed_gross),
        travel=travel,
        travel_shared=False,
        future=_is_future(assignment.match_at, now),
        approved=assignment.approved,
        status="computed",
        trip_eligible=False,
        tax_mode=assignment.tax_mode or "judge",
        travel_days=days,
        manual_info=assignment.manual_info,
    )


def settle_judges(
    assignments: Iterable[Assignment],
    *,
    province: str,
    central_versions: Iterable[Any],
    province_versions: Iterable[Any],
    now: datetime,
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    include_future: bool = False,
    include_zprp: bool = False,
    names: Optional[dict[str, str]] = None,
    share_trips: bool = True,
) -> list[JudgeSettlement]:
    """
    Miesiac wszystkich sedziow.

    `include_future` NIE jest drugim zestawem danych, tylko filtrem: wiersze
    lezą w bazie niezaleznie, a przelacznik decyduje, czy mecz jeszcze
    nierozegrany wchodzi do sumy. Dzieki temu odpowiedz „ile bedzie" i „ile
    jest" pochodzi z tego samego zrodla i nie ma jak sie rozjechac.

    `include_zprp` dziala tak samo: obsady rozliczane przez ZPRP (patrz
    `settlement_rates.zprp_settlement_reason`) leza w bazie, a przelacznik
    decyduje, czy wchodza do sumy. Domyslnie NIE - to rozliczenie okregu.
    """
    central_versions = list(central_versions or [])
    province_versions = list(province_versions or [])
    names = names or {}

    settled: list[SettledMatch] = []
    for assignment in assignments:
        when = assignment.match_at.date() if assignment.match_at else None
        if date_from and (when is None or when < date_from):
            continue
        if date_to and (when is None or when > date_to):
            continue
        # Odsiew PRZED rachunkiem: prog 200 zl i podatek licza sie od sumy tego,
        # co wyplaca OKREG - Superliga nie moze podbic podatku od juniorow.
        if not include_zprp and _zprp_reason(assignment):
            continue
        item = settle_match(
            assignment,
            province=province,
            central_versions=central_versions,
            province_versions=province_versions,
            now=now,
        )
        if item.future and not include_future:
            continue
        settled.append(item)

    # Sklejanie turnieju MUSI isc po odsiewie, bo dojazd i stawke placi
    # najwczesniejszy mecz Z TYCH, ktore weszly do rozliczenia.
    _mark_tournaments(settled, province_versions=province_versions)
    # `share_trips=False` liczy STARA regula (dojazd przy kazdym meczu) - dla
    # skryptu, ktory szuka sytuacji sprzed nowej reguly.
    _mark_day_trips(settled, enabled=share_trips)

    by_judge: dict[str, JudgeSettlement] = {}
    for item in settled:
        entry = by_judge.get(item.judge_id)
        if entry is None:
            entry = JudgeSettlement(
                judge_id=item.judge_id,
                judge_name=names.get(item.judge_id, ""),
            )
            by_judge[item.judge_id] = entry
        entry.matches.append(item)

    for entry in by_judge.values():
        entry.matches.sort(key=lambda m: (m.match_at or datetime.min.replace(tzinfo=timezone.utc), m.match_key))
        entry.match_count = len(entry.matches)
        entry.future_count = sum(1 for m in entry.matches if m.future)
        entry.missing_distance = sum(1 for m in entry.matches if m.status == "missing-distance")
        entry.missing_rate = sum(1 for m in entry.matches if m.status == "missing-rate")
        entry.guessed_stage = sum(1 for m in entry.matches if m.stage_guessed)

        # ⚠ Koszty uzysku i podatek od SUMY miesiaca, nie mecz po meczu -
        # decyzja uzytkownika z 09.09.2026. Prog 200 zl wypada raz.
        # Obsady rozliczane przez ZPRP (tylko z przelacznikiem `include_zprp`)
        # licza sie osobno, RACHUNEK PO RACHUNKU (ZPRP wystawia rachunek za
        # kazdy mecz) i regula rachunku ZPRP: koszty do grosza, podatek do
        # pelnych zlotych - patrz `R.settle_by_payer`. Bez obsad ZPRP to
        # dokladnie dawne `R.settle_period(total_gross)`.
        entry.manual_person = MP.is_person_id(entry.judge_id)
        entry.tax_mode = next(
            (m.tax_mode for m in entry.matches if m.tax_mode in MP.FLAT_MODES), MP.TAX_JUDGE
        ) if entry.manual_person else MP.TAX_JUDGE
        if entry.tax_mode in MP.FLAT_MODES:
            # Osoba reczna bez potracen: kwota wpisana = kwota wyplacana.
            parts = R.flat_parts(money_sum(m.gross for m in entry.matches))
        else:
            parts = R.settle_by_payer(
                money_sum(m.gross for m in entry.matches if not m.zprp_reason),
                [m.gross for m in entry.matches if m.zprp_reason],
            )
        entry.gross = parts["gross"]
        entry.costs = parts["costs"]
        entry.taxable = parts["taxable"]
        entry.tax = parts["tax"]
        entry.net = parts["net"]
        entry.travel = round(sum(m.travel for m in entry.matches), 2)
        entry.total = round(entry.net + entry.travel, 2)

    return sorted(by_judge.values(), key=lambda e: (_sort_name(e.judge_name), e.judge_id))


#: Polska kolejnosc liter. Stary klucz zamienial tekst na ASCII i gubil „Ł"
#: („Łukasik" ladowal miedzy U), a do tego sortowal po IMIENIU - ZPRP podaje
#: nazwiska jako „Imie NAZWISKO".
_PL_ALPHABET = "AĄBCĆDEĘFGHIJKLŁMNŃOÓPQRSŚTUVWXYZŹŻ"
_PL_RANK = {letter: index for index, letter in enumerate(_PL_ALPHABET)}


def _letter_rank(char: str) -> int:
    rank = _PL_RANK.get(char)
    if rank is None:
        # Obce litery (Ü, É) ida jako litera bazowa; spacja i lacznik przed literami.
        rank = _PL_RANK.get(unicodedata.normalize("NFKD", char)[:1], -1)
    return rank


def _collate(text: str) -> tuple:
    return tuple(_letter_rank(char) for char in text.upper())


def split_judge_name(value: str) -> "tuple[str, str] | None":
    """
    „Imie NAZWISKO" z ZPRP -> (nazwisko, imiona).

    Nazwisko to czlony pisane wersalikami, takze dwuczlonowe („KOWALSKA-NOWAK",
    „KOWALSKA NOWAK"); dwa imiona („Anna Maria") zostaja imionami. Napis juz
    odwrocony („KOWALSKI Jan") tez sie zgadza. Bez wersalikow - ostatni czlon.
    Sam numer albo pusto: None, taki sedzia idzie na koniec listy.

    Ta sama regula siedzi w BAZA_web (`components/settlements/judgeName.ts`),
    zeby lista na ekranie i PDF mialy jedna kolejnosc.
    """
    tokens = str(value or "").split()
    if not tokens or all(token.isdigit() for token in tokens):
        return None
    caps = [token == token.upper() and token != token.lower() for token in tokens]
    if any(caps) and not all(caps):
        surname = " ".join(token for token, cap in zip(tokens, caps) if cap)
        given = " ".join(token for token, cap in zip(tokens, caps) if not cap)
        return surname, given
    if len(tokens) == 1:
        return tokens[0], ""
    return tokens[-1], " ".join(tokens[:-1])


def _sort_name(value: str) -> tuple:
    """Kolejnosc zestawien i przejazdow: NAZWISKO, potem imiona, po polsku."""
    parts = split_judge_name(value)
    if parts is None:
        return (1, (), ())
    surname, given = parts
    return (0, _collate(surname), _collate(given))


def display_judge_name(value: str) -> str:
    """Jednolity zapis na ekranie i dokumentach: ``NAZWISKO Imię``."""
    parts = split_judge_name(value)
    if parts is None:
        return str(value or "").strip()
    surname, given = parts
    surname = surname.upper()
    given = " ".join(part[:1].upper() + part[1:].lower() for part in given.split())
    return f"{surname} {given}".strip()


def totals_of(entries: Iterable[JudgeSettlement]) -> dict[str, int | float]:
    entries = list(entries)
    return {
        "judges": len(entries),
        "matches": sum(e.match_count for e in entries),
        "future": sum(e.future_count for e in entries),
        "gross": money_sum(e.gross for e in entries),
        "costs": money_sum(e.costs for e in entries),
        "taxable": money_sum(e.taxable for e in entries),
        "tax": sum(e.tax for e in entries),
        "net": money_sum(e.net for e in entries),
        "travel": round(sum(e.travel for e in entries), 2),
        "penalty": money_sum(e.penalty for e in entries),
        "penalty_gross": money_sum(e.penalty_gross for e in entries),
        "total": round(sum(e.total for e in entries), 2),
    }


# ---------------------------------------------------------------------------
# Obsady rozliczane przez ZPRP
# ---------------------------------------------------------------------------

@dataclass
class ZprpMatch:
    """
    Obsada, ktora rozlicza ZPRP, nie okreg. BEZ kwot - okreg ich nie wyplaca,
    a ekran potrzebuje jej tylko po to, zeby mecz nie zniknal bez slowa.
    """

    match_key: str
    judge_id: str
    match_at: Optional[datetime]
    day: Optional[date]
    match_code: str
    category: str
    role: str
    city: str
    teams: str
    future: bool
    reason: str


def zprp_matches(
    assignments: Iterable[Assignment],
    *,
    now: datetime,
    date_from: Optional[date] = None,
    date_to: Optional[date] = None,
    include_future: bool = False,
) -> list[ZprpMatch]:
    """
    Obsady ZPRP z okresu - z TYMI SAMYMI filtrami okresu i przyszlych meczow,
    co w `settle_judges`. Inaczej ekran mowilby „1 mecz poza rozliczeniem"
    o meczu z innego miesiaca albo o takim, ktory sie jeszcze nie odbyl.
    """
    out: list[ZprpMatch] = []
    for assignment in assignments:
        reason = _zprp_reason(assignment)
        if not reason:
            continue
        when = assignment.match_at.date() if assignment.match_at else None
        if date_from and (when is None or when < date_from):
            continue
        if date_to and (when is None or when > date_to):
            continue
        future = _is_future(assignment.match_at, now)
        if future and not include_future:
            continue
        out.append(
            ZprpMatch(
                match_key=assignment.match_key,
                judge_id=assignment.judge_id,
                match_at=assignment.match_at,
                day=when,
                match_code=assignment.match_code,
                category=R.category_label(assignment.match_code),
                role=assignment.role,
                city=assignment.city or assignment.hall,
                teams=assignment.teams,
                future=future,
                reason=reason,
            )
        )
    out.sort(key=lambda m: (m.match_at or datetime.min.replace(tzinfo=timezone.utc), m.match_key))
    return out


# ---------------------------------------------------------------------------
# Miesiac po miesiacu
# ---------------------------------------------------------------------------

def monthly_totals(
    assignments: Iterable[Assignment],
    *,
    province: str,
    central_versions: Iterable[Any],
    province_versions: Iterable[Any],
    now: datetime,
    include_future: bool = False,
    include_zprp: bool = False,
) -> list[dict[str, int]]:
    """
    Sumy kazdego miesiaca, w ktorym cos jest - do siatki sezonow.

    Wola `settle_judges` miesiac po miesiacu, zamiast liczyc sezon jednym
    przebiegiem: podatek i prog 200 zl licza sie od sumy MIESIACA, wiec kwota
    w kafelku siatki musi wyjsc z dokladnie tego rachunku, ktory pokaze sie
    po kliknieciu w ten miesiac.
    """
    assignments = list(assignments)
    central_versions = list(central_versions or [])
    province_versions = list(province_versions or [])

    months: set[tuple[int, int]] = set()
    for assignment in assignments:
        if assignment.match_at is None:
            continue
        if not include_zprp and _zprp_reason(assignment):
            continue
        if not include_future and _is_future(assignment.match_at, now):
            continue
        day = assignment.match_at.date()
        months.add((day.year, day.month))

    out: list[dict[str, int]] = []
    for year, month in sorted(months):
        entries = settle_judges(
            assignments,
            province=province,
            central_versions=central_versions,
            province_versions=province_versions,
            now=now,
            date_from=date(year, month, 1),
            date_to=date(year, month, calendar.monthrange(year, month)[1]),
            include_future=include_future,
            include_zprp=include_zprp,
        )
        totals = totals_of(entries)
        if totals["matches"]:
            out.append({"year": year, "month": month, **totals})
    return out


# ---------------------------------------------------------------------------
# Lista kosztow przejazdow
# ---------------------------------------------------------------------------

@dataclass
class TravelRow:
    """Jeden wyjazd - jeden wiersz Listy kosztow przejazdow."""

    judge_id: str
    judge_name: str
    day: Optional[date]
    route: str
    one_way_km: float
    total_km: float
    rate: float
    amount: float
    #: Źródło kilometrów („zprp-table" = ogólnopolska tabela ZPRP) - wydruk
    #: oznacza nim kilometry potwierdzone oficjalnymi ryczałtami.
    distance_source: Optional[str] = None
    #: Ile dni obecności płaci dojazd (turniej ręczny: raz na dzień; `total_km` już to uwzględnia).
    days: int = 1


def travel_rows(entries: Iterable[JudgeSettlement]) -> list[TravelRow]:
    """
    Wyjazdy do wydruku.

    Wchodza tylko mecze, ktore FAKTYCZNIE placa dojazd: pominiete sa te ze
    sklejonego wyjazdu (`travel_shared`) i te bez kilometrowki - wiersz na 0 zl
    w liscie kosztow to szum, a nie informacja.

    Trasa w postaci „Bystra-Gliwice-Bystra", bo dojazd rozlicza sie w obie
    strony i tak wyglada dotychczasowy dokument okregu.
    """
    rows: list[TravelRow] = []
    for entry in entries:
        for match in entry.matches:
            if match.travel_shared or not match.travel:
                continue
            home = str(match.home_city or "").strip()
            away = str(match.city or "").strip()
            route = f"{home}-{away}-{home}" if home and away else (away or home or "-")
            rows.append(
                TravelRow(
                    judge_id=entry.judge_id,
                    judge_name=entry.judge_name,
                    day=match.day,
                    route=route,
                    one_way_km=float(match.distance_km or 0),
                    total_km=float(match.distance_km or 0) * R.ROUND_TRIP * max(1, int(match.travel_days or 1)),
                    rate=match.km_rate,
                    amount=match.travel,
                    distance_source=match.distance_source,
                    days=max(1, int(match.travel_days or 1)),
                )
            )
    rows.sort(key=lambda r: (_sort_name(r.judge_name), r.day or date.min, r.route))
    return rows
